"""Audit the observed outcome of one managed USB copy and submit an eligible report."""

from contextlib import contextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sys
import uuid

from log_writer import write_usb_delivery_status, write_usb_execution_event


_POLICY_REFUSALS = {"CONTENT_MATCH", "EXIT_POINT_BLOCKED", "FILE_TYPE_BLOCKED"}
_TRANSFER_ACTIONS = {"ALLOW": "ALLOWED", "LOG": "LOGGED"}


def _open_audit_entry(native, parent, name, access, *, directory):
    try:
        return native._open_relative(parent, name, access, native._SHARE_READ,
                                     directory=directory, dont_reparse=True)
    except FileNotFoundError:
        try:
            return native._open_relative(parent, name, access, native._SHARE_READ,
                                         directory=directory, create=True, dont_reparse=True)
        except FileExistsError:
            return native._open_relative(parent, name, access, native._SHARE_READ,
                                         directory=directory, dont_reparse=True)


@contextmanager
def _request_identities(storage, source, destination):
    native = storage.native
    source = storage._local_path(os.path.abspath(source))
    destination = storage._local_path(destination)
    with (storage._directory_chain(source.parent) as (parent, _, _),
          storage._owned_directory_handles() as handles,
          storage._directory_chain(destination) as (_, _, destination_ids)):
        # Hold the source without delete sharing, and query metadata only.
        handle = native._open_relative(parent, source.name, native._FILE_READ_ATTRIBUTES,
                                       native._SHARE_READ | native._SHARE_WRITE,
                                       directory=False, dont_reparse=True)
        handles.append(handle)
        version = native._file_version(handle)
        if version is None:
            raise OSError("USB audit could not verify the source file")
        yield version[:2], destination_ids[-1]


@contextmanager
def _audit_file(filename, source, destination):
    if sys.platform != "win32":
        raise OSError("USB audit requires Windows")
    import _windows_managed_copy as storage

    profile = Path(os.environ.get("LOCALAPPDATA", ""))
    system_drive = os.environ.get("SystemDrive", "")
    if (not re.fullmatch(r"[A-Za-z]:", system_drive) or not profile.is_absolute()
            or profile.drive.casefold() != system_drive.casefold()):
        raise OSError("USB audit requires a local profile on the system drive")

    profile = Path(os.path.abspath(profile))
    journal = profile / "DLP" / "usb-audit"

    native = storage.native
    volume = native.local_fixture_volume(profile.anchor)
    with (_request_identities(storage, source, destination) as (source_id, destination_id),
          storage._directory_chain(storage._local_path(profile)) as (parent, volume_id, profile_ids),
          storage._owned_directory_handles() as handles):
        if volume.casefold() != volume_id.casefold():
            raise OSError("USB audit volume changed")
        if destination_id in profile_ids:
            raise OSError("USB audit path overlaps the destination")
        for name in journal.relative_to(profile).parts:
            # Check each opened ancestor before creating any child under it.
            parent = _open_audit_entry(native, parent, name, storage._DIRECTORY_ACCESS, directory=True)
            handles.append(parent)
            native._require_directory(parent)
            if native._identity(parent) == destination_id:
                raise OSError("USB audit path overlaps the destination")

        append_access = 0x0004 | native._FILE_READ_ATTRIBUTES  # FILE_APPEND_DATA
        handle = _open_audit_entry(native, parent, filename, append_access, directory=False)
        with native._binary_stream(handle, "ab") as stream:
            version = native._file_version(handle)
            if version is None or version[:2] == source_id:
                raise OSError("USB audit file is unsafe or overlaps the source")
            yield stream.fileno()


def _server_action(outcome, assessment, winner, admission):
    publication = outcome["publication"]
    status = outcome["status"]
    if publication == "CONFIRMED" and status in {"TRANSFERRED", "CLEANUP_UNCONFIRMED"}:
        return _TRANSFER_ACTIONS.get(winner.get("verdict"))

    # A close failure can accompany a pre-write refusal. It does not erase the refusal.
    if (publication != "NOT_PUBLISHED" or status not in {"DENIED", "CLEANUP_UNCONFIRMED"}
            or outcome["staging_name"] is not None or outcome["bytes_staged"] != 0
            or outcome["bytes_transferred"] != 0 or outcome["cleanup"] == "REMOVED"):
        return None
    if outcome["reason"] == "UNLISTED" and admission.get("status") == "UNLISTED":
        return "BLOCKED_TRANSFER"
    if (outcome["reason"] == "POLICY_BLOCK" and winner.get("verdict") == "BLOCK"
            and winner.get("policy_action") == "BLOCK" and winner.get("reason") in _POLICY_REFUSALS
            and winner.get("policy_id") is not None
            and winner["policy_id"] == assessment.get("decision_policy_id")):
        return "BLOCKED_TRANSFER"
    return None


def _inspection_evidence(result):
    if not result:
        return None
    return {
        **{key: result[key] for key in (
            "policy_id", "policy_action", "verdict", "reason", "confidence_level",
            "inspection_coverage", "requires_full_inspection", "content_detected",
        )},
        "matched_rule_ids": list(result["matched_rule_ids"]),
        "inspection_stages": dict(result["inspection_stages"]),
    }


def _admission_evidence(admission):
    if admission is None:
        return None
    return {key: admission[key] for key in ("admitted", "status", "diagnostic")}


def _execution_event(outcome):
    assessment = outcome["assessment"] or {}
    winner = assessment.get("policy_verdict") or {}
    initial = assessment.get("admission")
    boundary = outcome["boundary_admission"]
    action = _server_action(outcome, assessment, winner, boundary or initial or {})
    policies = assessment.get("policy_evidence", [])

    attributed = {}
    if outcome["reason"] == "REQUIRED_INSPECTION_INCOMPLETE":
        attributed = next((item for item in policies
                           if item["policy_id"] == assessment["decision_policy_id"]), {})
    elif outcome["reason"] == "POLICY_BLOCK" or outcome["publication"] == "CONFIRMED":
        attributed = winner

    return {
        "event_id": uuid.uuid4().hex,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "exit_point_type": "USB",
        "execution_status": outcome["status"],
        "action_taken": action,
        "policy_id": attributed.get("policy_id"),
        "matched_rule_ids": list(attributed.get("matched_rule_ids", [])),
        "inspection_coverage": attributed.get("inspection_coverage"),
        "policy_snapshot": assessment.get("policy_snapshot"),
        "policy_verdict": _inspection_evidence(winner),
        "policy_evidence": [_inspection_evidence(item) for item in policies],
        "admission": _admission_evidence(initial),
        "boundary_admission": _admission_evidence(boundary),
        "cleanup_errors": [{key: item[key] for key in ("reason", "windows_error")}
                           for item in outcome["cleanup_errors"]],
        **{key: outcome[key] for key in (
            "reason", "source_size", "source_sha256", "staging_name", "bytes_staged", "bytes_transferred",
            "publication", "cleanup", "windows_error",
        )},
    }


def _submit_once(event, client):
    if event["action_taken"] is None:
        return "LOCAL_ONLY", None
    if client is None:
        return "NOT_CONFIGURED", None
    rules = event["matched_rule_ids"]
    if len(",".join(map(str, rules))) > 255:
        # Keep complete attribution locally when it cannot fit the server contract.
        return "NOT_REPRESENTABLE", None

    payload = {
        "hostname": client.hostname,
        "exit_point_type": event["exit_point_type"],
        "action_taken": event["action_taken"],
        "occurred_at": event["timestamp"],
        "policy_id": event["policy_id"],
        "matched_rule_ids": list(rules),
        "file_hash_sha256": event["source_sha256"],
        "destination_value": "Managed USB copy",
    }
    if event["policy_id"] is not None:
        payload["confidence_score"] = event["policy_verdict"]["confidence_level"]
    try:
        log_id = client.send_report(payload, require_ack=True, allow_redirects=False)
    except (Exception, KeyboardInterrupt):
        log_id = None
    if type(log_id) is int and log_id > 0:
        return "ACKNOWLEDGED", log_id
    return "UNACKNOWLEDGED", None


def report_managed_usb_copy(outcome, client, *, source, destination):
    """Return reporting metadata without modifying or re-executing the copy result."""
    if outcome.get("dry_run") is not False:
        return None

    event = _execution_event(outcome)
    local_audit = "RECORDED"
    try:
        with _audit_file("execution.jsonl", source, destination) as fd:
            write_usb_execution_event(fd, event)
    except (OSError, ValueError, KeyboardInterrupt):
        local_audit = "UNCONFIRMED"

    delivery, server_log_id = _submit_once(event, client)
    delivery_audit = "RECORDED"
    try:
        with _audit_file("delivery.jsonl", source, destination) as fd:
            write_usb_delivery_status(fd, event["event_id"], delivery, server_log_id=server_log_id)
    except (OSError, ValueError, KeyboardInterrupt):
        delivery_audit = "UNCONFIRMED"

    return {
        "event_id": event["event_id"],
        "timestamp": event["timestamp"],
        "action_taken": event["action_taken"],
        "local_audit": local_audit,
        "delivery": delivery,
        "delivery_audit": delivery_audit,
        "server_log_id": server_log_id,
    }
