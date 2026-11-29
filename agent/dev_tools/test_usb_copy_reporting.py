"""Exercise USB reporting end to end with synthetic files and no device or server access."""

from contextlib import contextmanager, redirect_stdout
from copy import deepcopy
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from policy_client import PolicyClient
import usb_copy_execution
import usb_copy_reporting
from usb_identity import UsbDeviceIdentity
import usb_managed_copy
import usb_preflight

if sys.platform == "win32":
    import _windows_managed_copy as storage


@unittest.skipUnless(sys.platform == "win32", "Windows NTFS fixtures required")
class UsbCopyReportingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="dlp-usb-report-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.assertEqual(root.drive.casefold(), os.environ["SystemDrive"].casefold())
        self.profile = root / "profile"
        self.profile.mkdir()
        self.destination = root / "destination"
        self.destination.mkdir()
        self.source = root / "sensitive-filename.txt"
        self.data = b"synthetic clean sample"
        self.source.write_bytes(self.data)
        self.config = root / "agent.ini"
        self.config.write_text(
            "[agent]\nserver_url=https://fixture.example.test/api\nhostname=LAB\n"
            "api_token=synthetic-api-token\n",
            encoding="utf-8",
        )
        self.journal = self.profile / "DLP" / "usb-audit"
        volume = usb_preflight._directory_volume(str(self.destination))
        self.start_patch(patch.object(usb_preflight, "collect_windows_usb_inventory", return_value=(
            UsbDeviceIdentity("fixture-disk", "LAB-SERIAL", (volume,)),
        )))
        self.start_patch(patch.dict(os.environ, {
            "LOCALAPPDATA": str(self.profile),
            "DLP_LOG_DIR": str(self.destination),
        }))
        self.policy = {
            "policy_id": 11, "name": "synthetic raw policy name", "action": "BLOCK",
            "exit_points": ["USB"], "file_types": [], "allowed_files": [], "allowed_locations": [],
            "content_rules": [
                {"id": 17, "rule_name": "synthetic raw rule name", "pattern": "SYNTHETIC_SECRET",
                 "rule_type": "REGEX", "category": "INTERNAL_DOC", "severity": "HIGH"},
            ],
        }
        self.snapshot = {"usb_whitelist": [{"serial_number": "LAB-SERIAL"}],
                         "applicable_policies": [self.policy]}
        self.get_policy = self.start_patch(patch.object(
            PolicyClient, "get_policy", autospec=True, return_value=self.snapshot,
        ))
        self.send = self.start_patch(patch.object(PolicyClient, "send_report", autospec=True, return_value=42))

    def start_patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def run_cli(self, *, execute=True, destination=None):
        output = io.StringIO()
        args = [str(self.source), str(destination or self.destination), "--config", str(self.config)]
        if execute:
            args.append("--execute")
        with redirect_stdout(output):
            usb_managed_copy.main(args)
        return json.loads(output.getvalue())

    def records(self, filename):
        return [json.loads(line) for line in (self.journal / filename).read_text(encoding="utf-8").splitlines()]

    def assert_audit(self, outcome, delivery="ACKNOWLEDGED"):
        event = self.records("execution.jsonl")[-1]
        receipt = self.records("delivery.jsonl")[-1]
        summary = outcome["reporting"]
        self.assertEqual(event["event_id"], summary["event_id"])
        self.assertEqual(event["timestamp"], summary["timestamp"])
        self.assertEqual(receipt["event_id"], summary["event_id"])
        self.assertEqual(receipt["status"], delivery)
        self.assertEqual(summary["delivery"], delivery)
        self.assertEqual(summary["local_audit"], "RECORDED")
        self.assertEqual(summary["delivery_audit"], "RECORDED")
        self.assertEqual(receipt.get("server_log_id"), summary["server_log_id"])
        self.assertEqual(receipt["reported_to_server"], delivery == "ACKNOWLEDGED")
        self.assertEqual(event["execution_status"], outcome["status"])
        for key in ("reason", "bytes_staged", "bytes_transferred", "publication", "cleanup", "cleanup_errors",
                    "source_sha256", "source_size", "staging_name", "windows_error"):
            self.assertEqual(event[key], outcome[key], key)
        return event

    def assert_submission(self, event, *, action, policy_id=None, rules=None):
        self.send.assert_called_once()
        self.assertEqual(self.send.call_args.kwargs, {"require_ack": True, "allow_redirects": False})
        payload = self.send.call_args.args[1]
        self.assertEqual(payload, {
            "hostname": "LAB",
            "exit_point_type": "USB",
            "occurred_at": event["timestamp"],
            "action_taken": action,
            "policy_id": policy_id,
            "matched_rule_ids": [] if rules is None else rules,
            "file_hash_sha256": event["source_sha256"],
            "destination_value": "Managed USB copy",
            **({"confidence_score": event["policy_verdict"]["confidence_level"]} if policy_id else {}),
        })
        self.assertEqual(event["action_taken"], action)
        self.assertEqual(event["policy_id"], policy_id)
        self.assertEqual(event["matched_rule_ids"], payload["matched_rule_ids"])

    def test_unlisted_denial_reports_blocked_without_writes_or_attribution(self):
        self.snapshot["usb_whitelist"] = []
        with patch.object(storage._BoundDirectory, "create_stage") as create:
            outcome = self.run_cli()
        create.assert_not_called()
        self.assertEqual((outcome["status"], outcome["reason"]), ("DENIED", "UNLISTED"))
        self.assertEqual(list(self.destination.iterdir()), [])
        event = self.assert_audit(outcome)
        self.assertIsNone(event["policy_verdict"])
        self.assertEqual(outcome["reporting"]["server_log_id"], 42)
        self.assert_submission(event, action="BLOCKED_TRANSFER")

    def test_boundary_whitelist_denial_does_not_report_earlier_policy_matches(self):
        self.source.write_bytes(b"SYNTHETIC_SECRET")
        self.policy["action"] = "REPORT_ONLY"
        self.get_policy.side_effect = [self.snapshot, {**self.snapshot, "usb_whitelist": []}]
        with patch.object(storage._BoundDirectory, "create_stage") as create:
            outcome = self.run_cli()
        create.assert_not_called()
        event = self.assert_audit(outcome)
        self.assertEqual(event["boundary_admission"]["status"], "UNLISTED")
        self.assertEqual(event["policy_verdict"]["matched_rule_ids"], [17])
        self.assert_submission(event, action="BLOCKED_TRANSFER")

    def test_content_block_uses_winner_and_policy_local_exceptions(self):
        self.source.write_bytes(b"SYNTHETIC_SECRET")
        self.snapshot["applicable_policies"] = [
            {**self.policy, "policy_id": 2},
            {**self.policy, "policy_id": 1, "allowed_files": [self.source.name]},
            self.policy,
        ]
        with patch.object(storage._BoundDirectory, "create_stage") as create:
            outcome = self.run_cli()
        create.assert_not_called()
        self.assertEqual((outcome["status"], outcome["reason"]), ("DENIED", "POLICY_BLOCK"))
        event = self.assert_audit(outcome)
        self.assertEqual(event["inspection_coverage"], "FULL")
        self.assertEqual(event["policy_verdict"]["reason"], "CONTENT_MATCH")
        self.assertEqual(event["policy_evidence"][0]["reason"], "ALLOWED_FILE")
        self.assert_submission(event, action="BLOCKED_TRANSFER", policy_id=11, rules=[17])

    def test_intentional_ruleless_and_file_type_blocks_are_reportable(self):
        for fields, reason in (
            ({"content_rules": []}, "EXIT_POINT_BLOCKED"),
            ({"file_types": [{"id": 7, "extension": "txt", "category": "DOCUMENT",
                             "always_block_regardless_content": True}]}, "FILE_TYPE_BLOCKED"),
        ):
            with self.subTest(reason=reason):
                self.send.reset_mock()
                self.snapshot["applicable_policies"] = [{**self.policy, **fields}]
                event = self.assert_audit(self.run_cli())
                self.assertEqual(event["policy_verdict"]["reason"], reason)
                self.assert_submission(event, action="BLOCKED_TRANSFER", policy_id=11)
        self.assertEqual(len({event["event_id"] for event in self.records("execution.jsonl")}), 2)
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_clean_copy_reports_allowed_after_acknowledged_publication(self):
        outcome = self.run_cli()
        self.assertEqual((outcome["status"], outcome["publication"]), ("TRANSFERRED", "CONFIRMED"))
        event = self.assert_audit(outcome)
        self.assertEqual(event["source_sha256"], hashlib.sha256(self.data).hexdigest())
        self.assertEqual(event["bytes_transferred"], len(self.data))
        self.assertEqual((self.destination / self.source.name).read_bytes(), self.data)
        self.assertEqual(self.get_policy.call_count, 2)
        self.assertEqual(event["policy_verdict"]["verdict"], "ALLOW")
        self.assert_submission(event, action="ALLOWED", policy_id=11)

    def test_report_only_copy_reports_logged_with_matched_rules(self):
        self.source.write_bytes(b"SYNTHETIC_SECRET")
        self.policy["action"] = "REPORT_ONLY"
        event = self.assert_audit(self.run_cli())
        self.assertEqual(event["policy_verdict"]["verdict"], "LOG")
        self.assertEqual(event["publication"], "CONFIRMED")
        self.assert_submission(event, action="LOGGED", policy_id=11, rules=[17])

    def test_ungoverned_copy_and_invalid_ack_preserve_null_attribution(self):
        self.snapshot["applicable_policies"] = []
        self.send.return_value = True
        event = self.assert_audit(self.run_cli(), "UNACKNOWLEDGED")
        self.assertEqual(event["publication"], "CONFIRMED")
        self.assertEqual(event["policy_verdict"]["reason"], "NOT_GOVERNED")
        self.assert_submission(event, action="ALLOWED")

    def test_required_inspection_failure_stays_local_with_the_requiring_policy(self):
        self.source.write_bytes(b"SYNTHETIC_SECRET")
        self.snapshot["applicable_policies"] = [
            {**self.policy, "content_rules": [{**self.policy["content_rules"][0], "pattern": "("}]},
            {**self.policy, "policy_id": 12, "action": "REPORT_ONLY"},
        ]
        outcome = self.run_cli()
        event = self.assert_audit(outcome, "LOCAL_ONLY")
        self.assertEqual(event["reason"], "REQUIRED_INSPECTION_INCOMPLETE")
        self.assertEqual(event["policy_id"], 11)
        self.assertEqual(event["inspection_coverage"], "ERROR")
        self.assertEqual(event["matched_rule_ids"], [])
        self.assertEqual(event["policy_verdict"]["policy_id"], 12)
        self.assertIsNone(event["action_taken"])
        self.send.assert_not_called()
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_fail_closed_engine_block_on_uninspectable_content_stays_local(self):
        with patch("content_inspection._extract", return_value=(None, True, [])):
            event = self.assert_audit(self.run_cli(), "LOCAL_ONLY")
        self.assertEqual(event["reason"], "POLICY_BLOCK")
        self.assertEqual(event["policy_verdict"]["reason"], "ENCRYPTED_CONTENT")
        self.assertEqual(event["inspection_coverage"], "UNSUPPORTED")
        self.send.assert_not_called()

    def test_unavailable_policy_identity_and_source_failures_stay_local(self):
        self.get_policy.return_value = None
        unavailable = self.assert_audit(self.run_cli(), "LOCAL_ONLY")
        self.assertEqual(unavailable["reason"], "WHITELIST_UNAVAILABLE")
        self.get_policy.return_value = self.snapshot
        with patch.object(usb_preflight, "collect_windows_usb_inventory", return_value=()):
            unknown = self.assert_audit(self.run_cli(), "LOCAL_ONLY")
        self.assertEqual(unknown["reason"], "IDENTITY_UNKNOWN")
        with patch.object(storage, "read_source_snapshot", side_effect=PermissionError("fixture")):
            failed = self.assert_audit(self.run_cli(), "LOCAL_ONLY")
        self.assertEqual((failed["execution_status"], failed["reason"]), ("FAILED", "SOURCE_UNAVAILABLE"))
        self.get_policy.side_effect = [self.snapshot, {**self.snapshot, "applicable_policies": None}]
        missing = self.assert_audit(self.run_cli(), "LOCAL_ONLY")
        self.assertEqual(missing["reason"], "POLICY_UNAVAILABLE")
        self.send.assert_not_called()
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_incomplete_transfer_stays_local_with_acknowledged_staging_bytes(self):
        with patch.object(storage._Stage, "flush", side_effect=ctypes.WinError(1117)):
            event = self.assert_audit(self.run_cli(), "LOCAL_ONLY")
        self.assertEqual((event["execution_status"], event["reason"]), ("INCOMPLETE", "STAGE_FLUSH_FAILED"))
        self.assertEqual((event["bytes_staged"], event["bytes_transferred"]), (len(self.data), 0))
        self.assertEqual((event["publication"], event["cleanup"]), ("NOT_PUBLISHED", "REMOVED"))
        self.send.assert_not_called()
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_uncertain_publication_stays_local_even_if_final_name_exists(self):
        publish = storage._Stage.publish

        def publish_then_disconnect(stage, name):
            publish(stage, name)
            raise ctypes.WinError(1117)

        with patch.object(storage._Stage, "publish", publish_then_disconnect):
            event = self.assert_audit(self.run_cli(), "LOCAL_ONLY")
        self.assertEqual((event["execution_status"], event["publication"]), ("CLEANUP_UNCONFIRMED", "UNCONFIRMED"))
        self.assertIsNone(event["bytes_transferred"])
        self.assertEqual((self.destination / self.source.name).read_bytes(), self.data)
        self.send.assert_not_called()

    def test_confirmed_publication_remains_reportable_after_teardown_failure(self):
        bind = storage.bind_destination

        @contextmanager
        def fail_after_close(path):
            with bind(path) as bound:
                yield bound
            raise ctypes.WinError(6)

        with patch.object(storage, "bind_destination", fail_after_close):
            event = self.assert_audit(self.run_cli())
        self.assertEqual((event["execution_status"], event["publication"], event["cleanup"]),
                         ("CLEANUP_UNCONFIRMED", "CONFIRMED", "UNCONFIRMED"))
        self.assertEqual(event["bytes_transferred"], len(self.data))
        self.assertEqual(event["cleanup_errors"], [{"reason": "DESTINATION_TEARDOWN_FAILED", "windows_error": 6}])
        self.assert_submission(event, action="ALLOWED", policy_id=11)

    def test_delivery_failure_does_not_change_or_repeat_execution(self):
        data = b"SYNTHETIC_SECRET"
        self.source.write_bytes(data)
        self.policy["action"] = "REPORT_ONLY"
        execute = usb_copy_execution.execute_managed_usb_copy
        observations = []
        bytes_at_submission = []

        def capture(*args, **kwargs):
            result = execute(*args, **kwargs)
            observations.append((result, deepcopy(result)))
            return result

        def fail_report(client, payload, *, require_ack, allow_redirects):
            published = self.destination / self.source.name
            bytes_at_submission.append(published.read_bytes() if published.exists() else None)
            payload["matched_rule_ids"].clear()
            raise OSError("synthetic-api-token")

        self.send.side_effect = fail_report
        with patch.object(usb_copy_execution, "execute_managed_usb_copy", side_effect=capture) as run:
            outcome = self.run_cli()
        run.assert_called_once()
        self.send.assert_called_once()
        self.assertEqual(bytes_at_submission, [data])
        observed, original = observations[0]
        self.assertEqual(observed, original)
        self.assertEqual({key: value for key, value in outcome.items() if key != "reporting"}, original)
        event = self.assert_audit(outcome, "UNACKNOWLEDGED")
        self.assertEqual((event["publication"], event["matched_rule_ids"]), ("CONFIRMED", [17]))
        self.assertEqual(list(self.destination.iterdir()), [self.destination / self.source.name])
        self.assertEqual(self.source.read_bytes(), data)
        journal = (self.journal / "execution.jsonl").read_text(encoding="utf-8")
        for raw in (self.source.name, "SYNTHETIC_SECRET", "synthetic raw", "synthetic-api-token",
                    "fixture.example.test", "LAB-SERIAL"):
            self.assertNotIn(raw, journal)

    def test_local_write_failure_is_independent_of_transfer_and_delivery(self):
        with patch.object(usb_copy_reporting, "write_usb_execution_event", side_effect=OSError("fixture")):
            outcome = self.run_cli()
        self.assertEqual((outcome["status"], outcome["publication"]), ("TRANSFERRED", "CONFIRMED"))
        self.assertEqual(outcome["reporting"]["local_audit"], "UNCONFIRMED")
        self.assertEqual(outcome["reporting"]["delivery"], "ACKNOWLEDGED")
        self.assertEqual(self.records("delivery.jsonl")[0]["server_log_id"], 42)
        self.send.assert_called_once()

    def test_overlong_rule_attribution_is_preserved_locally(self):
        self.source.write_bytes(b"SYNTHETIC_SECRET")
        rules = list(range(1000000000, 1000000024))
        self.policy["content_rules"] = [{**self.policy["content_rules"][0], "id": rule} for rule in rules]
        event = self.assert_audit(self.run_cli(), "NOT_REPRESENTABLE")
        self.assertEqual(event["matched_rule_ids"], rules)
        self.assertEqual(event["reason"], "POLICY_BLOCK")
        self.send.assert_not_called()

    def test_selected_destination_is_never_used_as_an_audit_directory(self):
        self.snapshot["usb_whitelist"] = []
        outcome = self.run_cli(destination=self.profile)
        self.assertEqual(list(self.profile.iterdir()), [])
        self.assertEqual(outcome["reporting"]["local_audit"], "UNCONFIRMED")
        self.assertEqual(outcome["reporting"]["delivery_audit"], "UNCONFIRMED")
        self.send.assert_called_once()

    def test_destination_alias_is_detected_before_journal_creation(self):
        self.snapshot["usb_whitelist"] = []
        alias = self.profile.with_name("PROFIL~1")
        volume = usb_preflight._directory_volume(str(self.profile))
        directory_chain = storage._directory_chain

        for destination in (self.profile, self.journal.parent):
            with self.subTest(destination=destination.name):
                destination.mkdir(exist_ok=True)
                existing_entries = list(destination.iterdir())

                def resolve_alias(path):
                    return directory_chain(destination if path == alias else path)

                self.send.reset_mock()
                with (patch.object(storage, "_directory_chain", side_effect=resolve_alias),
                      patch.object(usb_preflight, "_directory_volume", return_value=volume)):
                    outcome = self.run_cli(destination=alias)
                self.assertEqual((outcome["status"], outcome["reason"]), ("DENIED", "UNLISTED"))
                self.assertEqual(list(destination.iterdir()), existing_entries)
                self.assertFalse(self.journal.exists())
                self.assertEqual(outcome["reporting"]["local_audit"], "UNCONFIRMED")
                self.assertEqual(outcome["reporting"]["delivery_audit"], "UNCONFIRMED")
                self.assertEqual(outcome["reporting"]["delivery"], "ACKNOWLEDGED")
                self.send.assert_called_once()

    def test_journal_selected_as_source_through_alias_is_not_appended(self):
        self.snapshot["applicable_policies"] = []
        self.journal.mkdir(parents=True)
        native = storage.native
        open_relative = native._open_relative

        for filename, alias, status_key in (
            ("execution.jsonl", "EXECUT~1.JSO", "local_audit"),
            ("delivery.jsonl", "DELIVE~1.JSO", "delivery_audit"),
        ):
            with self.subTest(filename=filename):
                journal_file = self.journal / filename
                self.source = self.journal / alias
                data = b'{"synthetic":"source bytes"}\n'
                journal_file.write_bytes(data)
                source_access = []

                def resolve_alias(parent, name, access, share, **options):
                    if name == alias:
                        name = filename
                        source_access.append(access)
                    return open_relative(parent, name, access, share, **options)

                self.send.reset_mock()
                with patch.object(native, "_open_relative", side_effect=resolve_alias):
                    outcome = self.run_cli()
                self.assertEqual((outcome["status"], outcome["publication"]), ("TRANSFERRED", "CONFIRMED"))
                self.assertEqual(outcome["bytes_transferred"], len(data))
                self.assertEqual(journal_file.read_bytes(), data)
                self.assertEqual((self.destination / alias).read_bytes(), data)
                self.assertEqual(source_access, [native._FILE_READ_DATA | native._FILE_READ_ATTRIBUTES,
                                                 native._FILE_READ_ATTRIBUTES, native._FILE_READ_ATTRIBUTES])
                other_status = "delivery_audit" if status_key == "local_audit" else "local_audit"
                self.assertEqual(outcome["reporting"][status_key], "UNCONFIRMED")
                self.assertEqual(outcome["reporting"][other_status], "RECORDED")
                self.assertEqual(outcome["reporting"]["delivery"], "ACKNOWLEDGED")
                self.send.assert_called_once()

    def test_unresolved_source_skips_journal_creation_without_suppressing_delivery(self):
        self.snapshot["usb_whitelist"] = []
        self.source = self.source.with_name("unavailable.txt")
        outcome = self.run_cli()
        self.assertEqual((outcome["status"], outcome["reason"]), ("DENIED", "UNLISTED"))
        self.assertEqual(list(self.profile.iterdir()), [])
        self.assertEqual(outcome["reporting"]["local_audit"], "UNCONFIRMED")
        self.assertEqual(outcome["reporting"]["delivery_audit"], "UNCONFIRMED")
        self.assertEqual(outcome["reporting"]["delivery"], "ACKNOWLEDGED")
        self.send.assert_called_once()

    def test_cancelled_execution_stays_local_without_post(self):
        self.get_policy.side_effect = KeyboardInterrupt
        outcome = self.run_cli()
        event = self.assert_audit(outcome, "LOCAL_ONLY")
        self.assertEqual((event["execution_status"], event["reason"]), ("FAILED", "CANCELLED"))
        self.assertIsNone(event["action_taken"])
        self.assertEqual(list(self.destination.iterdir()), [])
        self.send.assert_not_called()

    def test_existing_hard_link_is_not_used_for_audit_writes(self):
        self.journal.mkdir(parents=True)
        unrelated = self.destination / "unrelated.txt"
        unrelated.write_bytes(b"leave this alone")
        os.link(unrelated, self.journal / "execution.jsonl")
        outcome = self.run_cli()
        self.assertEqual(outcome["reporting"]["local_audit"], "UNCONFIRMED")
        self.assertEqual(unrelated.read_bytes(), b"leave this alone")
        self.assertEqual(outcome["status"], "TRANSFERRED")
        self.send.assert_called_once()

    def test_audit_append_retains_the_validated_file_handle(self):
        append = usb_copy_reporting.write_usb_execution_event
        journal = self.journal / "execution.jsonl"

        def try_replace(fd, event):
            with self.assertRaises(PermissionError):
                journal.rename(journal.with_suffix(".old"))
            append(fd, event)

        with patch.object(usb_copy_reporting, "write_usb_execution_event", side_effect=try_replace):
            outcome = self.run_cli()
        self.assert_audit(outcome)
        self.assertFalse(journal.with_suffix(".old").exists())

    def test_dry_run_emits_neither_audit_nor_report(self):
        outcome = self.run_cli(execute=False)
        self.assertTrue(outcome["dry_run"])
        self.assertNotIn("reporting", outcome)
        self.assertIsNone(usb_copy_reporting.report_managed_usb_copy(
            outcome, object(), source=self.source, destination=self.destination,
        ))
        self.assertEqual(self.get_policy.call_count, 1)
        self.send.assert_not_called()
        self.assertEqual(list(self.destination.iterdir()), [])
        self.assertEqual(list(self.profile.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
