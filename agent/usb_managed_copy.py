"""Evaluate an explicit managed USB copy request without writing a destination."""

import argparse
from collections.abc import Callable, Mapping
import configparser
from contextlib import redirect_stdout
import io
import json
import os
import signal
import stat

from content_inspection import inspect_file
from policy_utils import get_exit_point_status, parse_applicable_policies
from usb_identity import UsbWhitelistStatus
from usb_preflight import policy_client_from_config, preflight_usb_destination, read_policy_from_config


_INSPECTION_SHORTCUTS = {"ALLOWED_FILE", "ALLOWED_LOCATION", "FILE_TYPE_BLOCKED", "OUT_OF_SCOPE"}


def _policy_evidence(inspection, required_policy_ids):
    policy_id = inspection.get("policy_id")
    matched = bool(inspection["matched_rule_ids"])
    return {
        "policy_id": policy_id,
        **{field: inspection[field] for field in (
            "policy_action", "verdict", "reason", "matched_rule_ids", "inspected",
            "inspection_coverage", "inspection_stages",
        )},
        "content_detected": matched,
        "confidence_level": inspection["confidence_level"] if matched else None,
        "requires_full_inspection": (
            policy_id in required_policy_ids and inspection["reason"] not in _INSPECTION_SHORTCUTS
        ),
    }


def _fetch_policy(get_policy):
    try:
        return get_policy()
    except (OSError, ValueError, KeyError, configparser.Error):
        return None


def _assess_admission(destination, response):
    admission = preflight_usb_destination(destination, response)
    admitted = admission.status is UsbWhitelistStatus.LISTED
    outcome = {
        "dry_run": True,
        "admission": {
            "admitted": admitted,
            "status": admission.status.value,
            "volume_id": admission.volume_id,
            "diagnostic": admission.diagnostic,
        },
        "policy_snapshot": "NOT_EVALUATED",
        "policy_verdict": None,
        "policy_evidence": [],
        "decision": "WOULD_DENY",
        "reason": admission.status.value,
        "decision_policy_id": None,
    }
    if not admitted:
        return outcome, None

    if not isinstance(response, Mapping) or response.get("applicable_policies") is None:
        outcome.update(policy_snapshot="UNAVAILABLE", reason="POLICY_UNAVAILABLE")
        return outcome, None
    try:
        policies = parse_applicable_policies(response)
    except ValueError:
        outcome.update(policy_snapshot="INVALID", reason="POLICY_INVALID")
        return outcome, None
    outcome["policy_snapshot"] = "VALID"
    return outcome, get_exit_point_status(policies, "USB")


def dry_run_managed_usb_copy(
    source: str | os.PathLike[str],
    destination: str | os.PathLike[str],
    *,
    get_policy: Callable[[], object],
) -> dict:
    """Fetch a policy response and diagnose one source file and USB destination directory."""
    outcome, status = _assess_admission(destination, _fetch_policy(get_policy))
    if status is None:
        return outcome

    try:
        source_path = os.fspath(source)
        if not isinstance(source_path, str) or not source_path:
            raise ValueError("Expected a source path")
        source_path = os.path.abspath(source_path)
        mode = os.stat(source_path).st_mode
    except (OSError, TypeError, ValueError):
        outcome["reason"] = "SOURCE_UNAVAILABLE"
        return outcome
    if not stat.S_ISREG(mode):
        outcome["reason"] = "SOURCE_NOT_FILE"
        return outcome
    return _inspect_request(outcome, status, source_path, destination)


def _inspect_request(outcome, status, source_path, destination, *, source_bytes=None):
    required_policy_ids = {
        policy["policy_id"] for policy in status.get("policies", ())
        if policy["action"] == "BLOCK" and policy["content_rules"]
    }
    inspections = []
    if source_bytes is None:
        source = {"open_stream": lambda: open(source_path, "rb")}
    else:
        source = {"source_bytes": source_bytes}
    winner = inspect_file(
        source_path, status, destination=os.fspath(destination), policy_results=inspections, **source,
    )
    evidence = [_policy_evidence(inspection, required_policy_ids) for inspection in inspections]
    policy_verdict = _policy_evidence(winner, required_policy_ids)
    incomplete = next((item for item in evidence if item["requires_full_inspection"]
                       and item["inspection_coverage"] != "FULL"), None)
    outcome.update(policy_verdict=policy_verdict, policy_evidence=evidence)

    if policy_verdict["verdict"] == "BLOCK":
        outcome.update(reason="POLICY_BLOCK", decision_policy_id=policy_verdict["policy_id"])
    elif incomplete is not None:
        outcome.update(reason="REQUIRED_INSPECTION_INCOMPLETE", decision_policy_id=incomplete["policy_id"])
    else:
        outcome.update(decision="WOULD_ALLOW", reason="POLICY_PERMITS",
                       decision_policy_id=policy_verdict["policy_id"])
    return outcome


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="Existing source file")
    parser.add_argument("destination", help="Existing Windows destination directory")
    parser.add_argument("--config", required=True, help="Registered agent INI for a fresh policy GET")
    parser.add_argument("--execute", action="store_true", help="Explicitly perform one managed copy")
    args = parser.parse_args(argv)

    def get_policy():
        return read_policy_from_config(args.config)

    if args.execute:
        from usb_copy_execution import execute_managed_usb_copy
        from usb_copy_reporting import report_managed_usb_copy

        try:
            client = policy_client_from_config(args.config)
        except (OSError, ValueError, KeyError, configparser.Error):
            client = None

        def get_execution_policy():
            if client is None:
                return None
            # The legacy client's error text may contain connection details.
            with redirect_stdout(io.StringIO()):
                return client.get_policy()

        cancelled = False

        def request_cancellation(*_):
            nonlocal cancelled
            cancelled = True

        previous = signal.signal(signal.SIGINT, request_cancellation)
        try:
            outcome = execute_managed_usb_copy(args.source, args.destination, get_policy=get_execution_policy,
                                               cancelled=lambda: cancelled)
            reporting = report_managed_usb_copy(outcome, client, source=args.source,
                                                destination=args.destination)
            outcome = {**outcome, "reporting": reporting}
        finally:
            signal.signal(signal.SIGINT, previous)
    else:
        outcome = dry_run_managed_usb_copy(args.source, args.destination, get_policy=get_policy)
    print(json.dumps(outcome))


if __name__ == "__main__":
    main()
