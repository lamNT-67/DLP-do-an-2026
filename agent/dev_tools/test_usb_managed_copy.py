"""Exercise managed USB copy decisions with synthetic sources and mocked storage."""

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import content_inspection
import usb_managed_copy as managed
import usb_preflight
from usb_identity import UsbDeviceIdentity, UsbWhitelistStatus


VOLUME_ID = "\\\\?\\volume{32ab4e0b-3ad0-4adf-9828-c28fbe3467cc}\\"
DESTINATION = r"F:\Synthetic destination"
SERIAL = "LAB-001"
DEVICE = UsbDeviceIdentity("lab-disk", SERIAL, (VOLUME_ID,))


def rule(rule_id, pattern, severity="HIGH"):
    return {"id": rule_id, "rule_name": f"Synthetic label {rule_id}", "rule_type": "REGEX",
            "pattern": pattern, "severity": severity, "category": "INTERNAL_DOC"}


def policy(policy_id, action, *rules, **conditions):
    return {
        "policy_id": policy_id, "name": f"Synthetic policy {policy_id}", "action": action,
        "exit_points": ["USB"], "content_rules": list(rules), "file_types": [],
        "allowed_files": [], "allowed_locations": [], **conditions,
    }


def snapshot(*policies):
    return {"usb_whitelist": [{"serial_number": SERIAL}], "applicable_policies": list(policies)}


class ManagedUsbCopyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "source.txt"
        self.source.write_text("ordinary sample", encoding="utf-8")

        platform = patch.object(usb_preflight.sys, "platform", "win32")
        directory_volume = patch.object(usb_preflight, "_directory_volume", return_value=VOLUME_ID)
        inventory = patch.object(usb_preflight, "collect_windows_usb_inventory", return_value=(DEVICE,))
        self.addCleanup(platform.stop)
        self.addCleanup(directory_volume.stop)
        self.addCleanup(inventory.stop)
        platform.start()
        directory_volume.start()
        self.inventory = inventory.start()

    def evaluate(self, response, *, source=None, destination=DESTINATION):
        get_policy = Mock(return_value=response)
        result = managed.dry_run_managed_usb_copy(
            self.source if source is None else source, destination, get_policy=get_policy,
        )
        get_policy.assert_called_once_with()
        self.assertIs(result["dry_run"], True)
        self.assertNotIn("action_taken", result)
        return result

    def test_unlisted_unknown_and_unavailable_devices_stop_before_inspection(self):
        for devices, response, status, diagnostic in (
            ((DEVICE,), {"usb_whitelist": []}, "UNLISTED", None),
            ((), snapshot(), "IDENTITY_UNKNOWN", "IDENTITY_UNVERIFIED"),
            ((DEVICE,), None, "WHITELIST_UNAVAILABLE", None),
            ((DEVICE,), {"usb_whitelist": [{"serial_number": 123}]}, "WHITELIST_UNAVAILABLE", None),
        ):
            with self.subTest(status=status, response=response), patch.object(managed, "inspect_file") as inspect:
                self.inventory.return_value = devices
                result = self.evaluate(response)
                self.assertEqual(result["admission"]["status"], status)
                self.assertEqual(result["admission"]["diagnostic"], diagnostic)
                self.assertFalse(result["admission"]["admitted"])
                self.assertEqual((result["decision"], result["reason"]), ("WOULD_DENY", status))
                self.assertEqual(result["policy_snapshot"], "NOT_EVALUATED")
                self.assertIsNone(result["policy_verdict"])
                self.assertEqual(result["policy_evidence"], [])
                inspect.assert_not_called()

    def test_inventory_failure_is_attributed_to_admission(self):
        self.inventory.side_effect = usb_preflight.UsbPreflightError("INVENTORY_TIMEOUT")
        result = self.evaluate(snapshot())
        self.assertEqual(result["admission"], {
            "admitted": False, "status": "IDENTITY_UNKNOWN",
            "volume_id": None, "diagnostic": "INVENTORY_TIMEOUT",
        })

    def test_each_request_fetches_once_and_fetch_failure_has_no_stale_fallback(self):
        get_policy = Mock(side_effect=[snapshot(), TimeoutError("synthetic policy timeout")])
        first = managed.dry_run_managed_usb_copy(self.source, DESTINATION, get_policy=get_policy)
        second = managed.dry_run_managed_usb_copy(self.source, DESTINATION, get_policy=get_policy)
        self.assertEqual(get_policy.call_count, 2)
        self.assertEqual(first["admission"]["status"], "LISTED")
        self.assertEqual(first["decision"], "WOULD_ALLOW")
        self.assertEqual(second["admission"]["status"], "WHITELIST_UNAVAILABLE")
        self.assertEqual(second["decision"], "WOULD_DENY")

    def test_valid_empty_or_non_usb_policy_snapshot_is_open(self):
        for response in (snapshot(), snapshot(policy(11, "BLOCK", exit_points=["CLIPBOARD"]))):
            with self.subTest(response=response), patch("builtins.open") as open_file:
                result = self.evaluate(response)
                self.assertEqual(result["admission"], {
                    "admitted": True, "status": "LISTED", "volume_id": VOLUME_ID, "diagnostic": None,
                })
                self.assertEqual(result["policy_snapshot"], "VALID")
                self.assertEqual(result["decision"], "WOULD_ALLOW")
                self.assertEqual(result["policy_evidence"], [])
                self.assertEqual(result["policy_verdict"]["reason"], "NOT_GOVERNED")
                self.assertIsNone(result["decision_policy_id"])
                open_file.assert_not_called()

    def test_missing_or_invalid_policy_snapshot_denies_listed_device(self):
        without_policies = {"usb_whitelist": snapshot()["usb_whitelist"]}
        for response, expected in (
            (without_policies, "UNAVAILABLE"),
            ({**without_policies, "applicable_policies": None}, "UNAVAILABLE"),
            ({**without_policies, "applicable_policies": {}}, "INVALID"),
            (snapshot(None), "INVALID"),
            (snapshot(policy(11, "OTHER")), "INVALID"),
            (snapshot(policy(11, "BLOCK", content_rules=None)), "INVALID"),
            (snapshot(policy(11, "BLOCK", allowed_files="source.txt")), "INVALID"),
            (snapshot(policy(11, "BLOCK", {"id": 2, "pattern": "ALPHA"})), "INVALID"),
            (snapshot(policy(11, "BLOCK"), policy(11, "REPORT_ONLY")), "INVALID"),
        ):
            with self.subTest(response=response), patch.object(managed, "inspect_file") as inspect:
                result = self.evaluate(response)
                self.assertTrue(result["admission"]["admitted"])
                self.assertEqual(result["policy_snapshot"], expected)
                self.assertEqual((result["decision"], result["reason"]), ("WOULD_DENY", "POLICY_" + expected))
                self.assertIsNone(result["policy_verdict"])
                inspect.assert_not_called()

    def test_listed_clean_file_has_full_required_inspection(self):
        result = self.evaluate(snapshot(policy(11, "BLOCK", rule(1, "ALPHA"))))
        self.assertEqual((result["decision"], result["decision_policy_id"]), ("WOULD_ALLOW", 11))
        evidence = result["policy_verdict"]
        self.assertEqual((evidence["verdict"], evidence["reason"], evidence["inspection_coverage"]),
                         ("ALLOW", "CLEAN", "FULL"))
        self.assertTrue(evidence["requires_full_inspection"])
        self.assertTrue(evidence["inspected"])
        self.assertFalse(evidence["content_detected"])
        self.assertEqual(evidence["matched_rule_ids"], [])

    def test_sensitive_content_keeps_block_and_report_only_semantics(self):
        self.source.write_text("synthetic ALPHA marker", encoding="utf-8")
        for action, verdict, decision in (
            ("BLOCK", "BLOCK", "WOULD_DENY"), ("REPORT_ONLY", "LOG", "WOULD_ALLOW"),
        ):
            with self.subTest(action=action):
                result = self.evaluate(snapshot(policy(11, action, rule(3, "ALPHA"))))
                self.assertEqual(result["decision"], decision)
                evidence = result["policy_verdict"]
                self.assertEqual((evidence["policy_action"], evidence["verdict"], evidence["reason"]),
                                 (action, verdict, "CONTENT_MATCH"))
                self.assertEqual(evidence["inspection_coverage"], "FULL")
                self.assertTrue(evidence["content_detected"])
                self.assertEqual(evidence["matched_rule_ids"], [3])

    def test_file_and_destination_exceptions_apply_only_to_owning_policy(self):
        self.source.write_text("ALPHA BETA", encoding="utf-8")
        for exception, reason in (
            ({"allowed_files": [self.source.name]}, "ALLOWED_FILE"),
            ({"allowed_locations": [DESTINATION]}, "ALLOWED_LOCATION"),
        ):
            with self.subTest(exception=exception):
                exempt = policy(11, "BLOCK", rule(1, "ALPHA"), **exception)
                other = policy(22, "BLOCK", rule(2, "BETA"), file_types=[
                    {"id": 1, "extension": "pdf", "category": "DOCUMENT",
                     "always_block_regardless_content": False},
                ])
                monitor = policy(33, "REPORT_ONLY", rule(3, "ALPHA"))
                result = self.evaluate(snapshot(exempt, monitor, other))
                self.assertEqual((result["decision"], result["decision_policy_id"]), ("WOULD_DENY", 22))
                self.assertEqual(result["policy_verdict"]["matched_rule_ids"], [2])
                self.assertEqual([item["policy_id"] for item in result["policy_evidence"]], [11, 22, 33])
                first, second, third = result["policy_evidence"]
                self.assertEqual((first["verdict"], first["reason"]), ("ALLOW", reason))
                self.assertFalse(first["requires_full_inspection"])
                self.assertEqual(first["inspection_stages"]["read"], "NOT_RUN")
                self.assertEqual((second["verdict"], third["verdict"]), ("BLOCK", "LOG"))

    def test_equal_verdicts_keep_existing_deterministic_attribution_and_one_source_read(self):
        self.source.write_text("ALPHA BETA", encoding="utf-8")
        policies = (policy(2, "BLOCK", rule(2, "BETA")), policy(10, "BLOCK", rule(10, "ALPHA")))
        with patch("builtins.open", wraps=open) as read:
            first = self.evaluate(snapshot(*policies))
            read.assert_called_once_with(str(self.source), "rb")
        self.assertEqual(first, self.evaluate(snapshot(*reversed(policies))))
        self.assertEqual(first["decision_policy_id"], 10)
        self.assertEqual(first["policy_verdict"]["matched_rule_ids"], [10])

    def test_incomplete_nonwinning_block_policy_refuses_despite_full_log_winner(self):
        self.source.write_text("ALPHA", encoding="utf-8")
        monitor = policy(11, "REPORT_ONLY", rule(1, "ALPHA"))
        first_incomplete = policy(22, "BLOCK", rule(2, "("))
        second_incomplete = policy(33, "BLOCK", rule(3, "["))
        result = self.evaluate(snapshot(second_incomplete, first_incomplete, monitor))
        self.assertEqual(result, self.evaluate(snapshot(monitor, first_incomplete, second_incomplete)))
        self.assertEqual((result["decision"], result["reason"], result["decision_policy_id"]),
                         ("WOULD_DENY", "REQUIRED_INSPECTION_INCOMPLETE", 22))
        self.assertEqual((result["policy_verdict"]["policy_id"], result["policy_verdict"]["verdict"],
                          result["policy_verdict"]["inspection_coverage"]), (11, "LOG", "FULL"))
        for incomplete in result["policy_evidence"][1:]:
            self.assertEqual((incomplete["verdict"], incomplete["reason"], incomplete["inspection_coverage"]),
                             ("ALLOW", "INSPECTION_INCOMPLETE", "ERROR"))
            self.assertEqual(incomplete["inspection_stages"]["scan"], "ERROR")
            self.assertTrue(incomplete["requires_full_inspection"])

    def test_partial_unsupported_and_error_coverage_refuse_required_inspection(self):
        for name, contents, coverage, reason in (
            ("partial.txt", b"ordinary", "PARTIAL", "INSPECTION_INCOMPLETE"),
            ("image.gif", b"GIF89a", "UNSUPPORTED", "NOT_INSPECTABLE"),
            ("broken.zip", b"PK\x03\x04", "ERROR", "NOT_INSPECTABLE"),
        ):
            with self.subTest(coverage=coverage), patch.object(content_inspection, "MAX_TEXT_CHARS", 2):
                source = self.root / name
                source.write_bytes(contents)
                result = self.evaluate(snapshot(policy(11, "BLOCK", rule(1, "ALPHA"))), source=source)
                self.assertEqual((result["decision"], result["reason"]), ("WOULD_DENY", "REQUIRED_INSPECTION_INCOMPLETE"))
                evidence = result["policy_verdict"]
                self.assertEqual((evidence["verdict"], evidence["reason"], evidence["inspection_coverage"]),
                                 ("ALLOW", reason, coverage))

    def test_incomplete_report_only_inspection_remains_advisory(self):
        source = self.root / "image.gif"
        source.write_bytes(b"GIF89a")
        result = self.evaluate(snapshot(policy(11, "REPORT_ONLY", rule(1, "ALPHA"))), source=source)
        self.assertEqual(result["decision"], "WOULD_ALLOW")
        evidence = result["policy_verdict"]
        self.assertEqual((evidence["verdict"], evidence["reason"], evidence["inspection_coverage"]),
                         ("ALLOW", "NOT_INSPECTABLE", "UNSUPPORTED"))
        self.assertFalse(evidence["requires_full_inspection"])

    def test_low_confidence_detection_keeps_log_and_coverage_controls_dry_run(self):
        self.source.write_text("ALPHA", encoding="utf-8")
        response = snapshot(policy(11, "BLOCK", rule(1, "ALPHA", severity="MEDIUM")))
        for limit, coverage, decision in ((2, "FULL", "WOULD_ALLOW"), (1, "PARTIAL", "WOULD_DENY")):
            with self.subTest(coverage=coverage), patch.object(content_inspection, "MAX_MATCHES_PER_RULE", limit):
                result = self.evaluate(response)
                self.assertEqual(result["decision"], decision)
                evidence = result["policy_verdict"]
                self.assertEqual((evidence["verdict"], evidence["reason"], evidence["inspection_coverage"],
                                  evidence["confidence_level"]), ("LOG", "CONTENT_MATCH", coverage, "LOW"))
                self.assertTrue(evidence["content_detected"])
                self.assertEqual(evidence["matched_rule_ids"], [1])

    def test_detected_block_takes_precedence_with_incomplete_coverage(self):
        self.source.write_text("ALPHA", encoding="utf-8")
        with patch.object(content_inspection, "MAX_MATCHES_PER_RULE", 1):
            result = self.evaluate(snapshot(policy(11, "BLOCK", rule(1, "ALPHA"))))
        self.assertEqual((result["decision"], result["reason"]), ("WOULD_DENY", "POLICY_BLOCK"))
        evidence = result["policy_verdict"]
        self.assertEqual((evidence["verdict"], evidence["reason"], evidence["inspection_coverage"]),
                         ("BLOCK", "CONTENT_MATCH", "PARTIAL"))
        self.assertEqual(evidence["matched_rule_ids"], [1])

    def test_ruleless_and_type_early_decisions_need_no_content_scan(self):
        always_block = [{"id": 1, "extension": "txt", "category": "DOCUMENT",
                         "always_block_regardless_content": True}]
        for record, verdict, reason, decision in (
            (policy(11, "BLOCK"), "BLOCK", "EXIT_POINT_BLOCKED", "WOULD_DENY"),
            (policy(11, "REPORT_ONLY"), "LOG", "EXIT_POINT_MONITORED", "WOULD_ALLOW"),
            (policy(11, "BLOCK", rule(1, "("), file_types=always_block),
             "BLOCK", "FILE_TYPE_BLOCKED", "WOULD_DENY"),
        ):
            with self.subTest(reason=reason):
                result = self.evaluate(snapshot(record))
                self.assertEqual(result["decision"], decision)
                evidence = result["policy_verdict"]
                self.assertEqual((evidence["verdict"], evidence["reason"]), (verdict, reason))
                self.assertEqual(evidence["inspection_stages"]["scan"], "NOT_RUN")
                self.assertFalse(evidence["requires_full_inspection"])

    def test_source_read_failure_preserves_original_evidence_and_exceptions(self):
        for action, verdict, decision in (
            ("BLOCK", "BLOCK", "WOULD_DENY"), ("REPORT_ONLY", "LOG", "WOULD_ALLOW"),
        ):
            with self.subTest(action=action), patch("builtins.open", side_effect=PermissionError("synthetic")):
                guarded = policy(11, action, rule(1, "ALPHA"))
                result = self.evaluate(snapshot(guarded))
                self.assertEqual(result["decision"], decision)
                evidence = result["policy_verdict"]
                self.assertEqual((evidence["policy_id"], evidence["verdict"], evidence["reason"],
                                  evidence["inspection_coverage"]), (11, verdict, "UNREADABLE", "ERROR"))
                self.assertFalse(evidence["content_detected"])
                self.assertEqual(evidence["inspection_stages"]["read"], "ERROR")
                exempt = self.evaluate(snapshot({**guarded, "allowed_files": [self.source.name]}))
                self.assertEqual(exempt["decision"], "WOULD_ALLOW")
                self.assertEqual(exempt["policy_verdict"]["reason"], "ALLOWED_FILE")

    def test_missing_or_nonregular_source_cannot_pass(self):
        for source, reason in ((self.root / "missing.txt", "SOURCE_UNAVAILABLE"), (self.root, "SOURCE_NOT_FILE")):
            with self.subTest(source=source):
                result = self.evaluate(snapshot(), source=source)
                self.assertEqual((result["decision"], result["reason"]), ("WOULD_DENY", reason))
                self.assertIsNone(result["policy_verdict"])

    def test_dry_run_does_not_create_write_rename_or_delete_destination_entries(self):
        destination = self.root / "destination"
        destination.mkdir()
        sentinel = destination / self.source.name
        sentinel.write_bytes(b"existing destination data")
        before = sentinel.stat().st_mtime_ns
        real_open = open

        def read_source_only(path, mode):
            self.assertEqual((Path(path), mode), (self.source, "rb"))
            return real_open(path, mode)

        allowed = usb_preflight.UsbDestinationPreflight(UsbWhitelistStatus.LISTED, VOLUME_ID)
        forbidden = Mock(side_effect=AssertionError("attempted filesystem mutation"))
        with patch.object(managed, "preflight_usb_destination", return_value=allowed), \
                patch("builtins.open", side_effect=read_source_only) as open_file, patch("io.open", forbidden), \
                patch.multiple(os, open=forbidden, mkdir=forbidden, rename=forbidden, replace=forbidden,
                               unlink=forbidden, remove=forbidden, rmdir=forbidden):
            result = self.evaluate(snapshot(policy(11, "BLOCK", rule(1, "ALPHA"))), destination=destination)
        self.assertEqual(result["decision"], "WOULD_ALLOW")
        open_file.assert_called_once_with(str(self.source), "rb")
        forbidden.assert_not_called()
        self.assertEqual(list(destination.iterdir()), [sentinel])
        self.assertEqual(sentinel.read_bytes(), b"existing destination data")
        self.assertEqual(sentinel.stat().st_mtime_ns, before)

    def test_cli_returns_structured_dry_run_and_reuses_configured_policy_get(self):
        output = io.StringIO()
        with patch.object(managed, "read_policy_from_config", return_value=snapshot()) as load, redirect_stdout(output):
            managed.main([str(self.source), DESTINATION, "--config", "synthetic.ini"])
        load.assert_called_once_with("synthetic.ini")
        result = json.loads(output.getvalue())
        self.assertIs(result["dry_run"], True)
        self.assertEqual((result["admission"]["status"], result["decision"]), ("LISTED", "WOULD_ALLOW"))
        self.assertNotIn("action_taken", result)


if __name__ == "__main__":
    unittest.main()
