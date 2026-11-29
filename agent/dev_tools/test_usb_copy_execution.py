"""Test managed-copy execution on isolated local fixtures with USB inventory mocked."""

from collections import Counter
from contextlib import contextmanager, redirect_stdout
import ctypes
import hashlib
import io
import json
from pathlib import Path, PureWindowsPath
import stat
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import content_inspection
import usb_copy_execution as execution
import usb_managed_copy
import usb_preflight
import usb_copy_reporting
from usb_identity import UsbDeviceIdentity

if sys.platform == "win32":
    import _windows_managed_copy as storage


def policy(action="BLOCK", pattern="SYNTHETIC_SECRET", **fields):
    return {
        "policy_id": 11, "name": "Synthetic USB policy", "action": action, "exit_points": ["USB"],
        "file_types": [], "allowed_files": [], "allowed_locations": [],
        "content_rules": [{"id": 17, "rule_name": "Synthetic label", "pattern": pattern,
                           "rule_type": "REGEX", "category": "INTERNAL_DOC", "severity": "HIGH"}],
        **fields,
    }


@unittest.skipUnless(sys.platform == "win32", "Windows handle-relative operations are required")
class UsbCopyExecutionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="dlp-usb-2b-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.assertEqual(self.root.drive.casefold(), Path(__file__).resolve().drive.casefold())
        source_directory = self.root / "source"
        source_directory.mkdir()
        self.source = source_directory / "source.txt"
        self.data = b"synthetic clean sample\n"
        self.source.write_bytes(self.data)
        self.destination = self.root / "destination"
        self.destination.mkdir()
        self.volume = usb_preflight._directory_volume(str(self.destination))
        self.request = {"usb_whitelist": [{"serial_number": "LAB-001"}], "applicable_policies": [policy()]}
        self.inventory = self.start_patch(patch.object(
            usb_preflight, "collect_windows_usb_inventory",
            return_value=(UsbDeviceIdentity("fixture-disk", "LAB-001", (self.volume,)),),
        ))
        self.volume_lookup = self.start_patch(
            patch.object(usb_preflight, "_directory_volume", return_value=self.volume)
        )

    def start_patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def run_copy(self, *, source=None, destination=None, get_policy=None, cancelled=None):
        return execution.execute_managed_usb_copy(
            self.source if source is None else source, self.destination if destination is None else destination,
            get_policy=get_policy if get_policy is not None else Mock(return_value=self.request),
            cancelled=cancelled,
        )

    def assert_empty_destination(self):
        self.assertEqual(list(self.destination.iterdir()), [])

    def assert_transferred(self, result, data):
        self.assertEqual((result["status"], result["publication"]), ("TRANSFERRED", "CONFIRMED"), result)
        self.assertEqual(result["bytes_staged"], len(data))
        self.assertEqual(result["bytes_transferred"], len(data))
        self.assertEqual(result["source_size"], len(data))
        self.assertEqual(result["source_sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual((self.destination / self.source.name).read_bytes(), data)
        self.assertIsNone(result["staging_name"])
        self.assertNotIn("action_taken", result)

    def test_clean_copy_publishes_exact_bytes_after_two_policy_fetches(self):
        get_policy = Mock(return_value=self.request)
        result = self.run_copy(get_policy=get_policy)
        self.assert_transferred(result, self.data)
        self.assertEqual(get_policy.call_count, 2)
        self.assertEqual(self.source.read_bytes(), self.data)
        self.assertEqual(result["assessment"]["policy_verdict"]["inspection_coverage"], "FULL")
        self.assertEqual(result["boundary_admission"]["status"], "LISTED")

    def test_report_only_match_copies_and_retains_detection_evidence(self):
        self.source.write_bytes(b"SYNTHETIC_SECRET")
        self.request["applicable_policies"] = [policy(action="REPORT_ONLY")]
        result = self.run_copy()
        self.assert_transferred(result, b"SYNTHETIC_SECRET")
        verdict = result["assessment"]["policy_verdict"]
        self.assertEqual((verdict["verdict"], verdict["reason"], verdict["matched_rule_ids"]),
                         ("LOG", "CONTENT_MATCH", [17]))

    def test_block_whitelist_and_incomplete_required_scan_never_create_a_stage(self):
        no_whitelist = {**self.request, "usb_whitelist": []}
        unfinished = {**self.request, "applicable_policies": [policy(pattern="(")]}
        self.source.write_bytes(b"SYNTHETIC_SECRET")
        with patch.object(storage._BoundDirectory, "create_stage", autospec=True) as create:
            for response, reason in ((self.request, "POLICY_BLOCK"), (no_whitelist, "UNLISTED"),
                                     (unfinished, "REQUIRED_INSPECTION_INCOMPLETE")):
                with self.subTest(reason=reason):
                    result = self.run_copy(get_policy=Mock(return_value=response))
                    self.assertEqual((result["status"], result["reason"], result["bytes_staged"]),
                                     ("DENIED", reason, 0))
                    self.assert_empty_destination()
            create.assert_not_called()

    def test_source_must_be_readable_and_regular_even_for_open_or_exempt_policy(self):
        for policies in ([], [policy(allowed_files=[self.source.name])]):
            self.request["applicable_policies"] = policies
            with self.subTest(policies=policies), \
                    patch.object(storage, "read_source_snapshot", side_effect=PermissionError("fixture")):
                result = self.run_copy()
                self.assertEqual((result["status"], result["reason"]), ("FAILED", "SOURCE_UNAVAILABLE"))
                self.assert_empty_destination()
        self.assertEqual(self.run_copy(source=self.root)["status"], "FAILED")
        self.assert_empty_destination()

    def test_source_limit_and_version_change_fail_before_writing(self):
        with patch.object(execution, "MAX_SOURCE_BYTES", 2):
            self.assertEqual(self.run_copy()["reason"], "SOURCE_SIZE_LIMIT")
        version = storage.native._file_version
        calls = 0

        def changed(handle):
            nonlocal calls
            current = version(handle)
            calls += 1
            return (*current[:-1], current[-1] + 1) if calls == 2 else current

        with patch.object(storage.native, "_file_version", side_effect=changed):
            result = self.run_copy()
        self.assertEqual((result["status"], result["reason"]), ("FAILED", "SOURCE_CHANGED"))
        self.assert_empty_destination()

    def test_snapshot_survives_source_path_replacement_before_inspection(self):
        original = self.source.with_name("original.txt")
        inspect = execution._inspect_request

        def replace_then_inspect(*args, **kwargs):
            self.source.rename(original)
            self.source.write_bytes(b"SYNTHETIC_SECRET")
            return inspect(*args, **kwargs)

        with patch.object(execution, "_inspect_request", side_effect=replace_then_inspect):
            result = self.run_copy()
        self.assert_transferred(result, self.data)
        self.assertEqual(original.read_bytes(), self.data)
        self.assertEqual(self.source.read_bytes(), b"SYNTHETIC_SECRET")

    def test_policy_change_and_unavailability_before_staging_refuse(self):
        changed = {**self.request, "applicable_policies": [policy(pattern="clean")]}
        invalid = {**self.request, "applicable_policies": None}
        for response, reason in ((changed, "POLICY_CHANGED"), (None, "WHITELIST_UNAVAILABLE"),
                                 (invalid, "POLICY_UNAVAILABLE"),
                                 ({**self.request, "usb_whitelist": []}, "UNLISTED")):
            with self.subTest(reason=reason), patch.object(storage._BoundDirectory, "create_stage") as create:
                result = self.run_copy(get_policy=Mock(side_effect=[self.request, response]))
                self.assertEqual((result["status"], result["reason"]), ("DENIED", reason))
                self.assertIsNotNone(result["boundary_admission"])
                create.assert_not_called()
                self.assert_empty_destination()

    def test_drive_letter_reassignment_can_be_listed_but_cannot_redirect_the_copy(self):
        other_volume = "\\\\?\\volume{c023e7c4-99ac-4c7d-a824-1c1a8ec46490}\\"
        replacement = UsbDeviceIdentity("different-disk", "LAB-001", (other_volume,))
        self.inventory.side_effect = [self.inventory.return_value, (replacement,)]
        self.volume_lookup.side_effect = [self.volume, self.volume, other_volume, other_volume]
        result = self.run_copy()
        self.assertEqual((result["status"], result["reason"]), ("DENIED", "DESTINATION_CHANGED"))
        self.assertEqual(result["boundary_admission"]["status"], "LISTED")
        self.assert_empty_destination()

    def test_same_volume_directory_identity_change_is_denied(self):
        replacement = self.root / "replacement"
        replacement.mkdir()
        native_chain = storage._directory_chain
        opened_destination = False

        @contextmanager
        def changed(path):
            nonlocal opened_destination
            if path == PureWindowsPath(self.destination):
                if opened_destination:
                    path = PureWindowsPath(replacement)
                opened_destination = True
            with native_chain(path) as opened:
                yield opened

        with patch.object(storage, "_directory_chain", side_effect=changed):
            result = self.run_copy()
        self.assertEqual((result["status"], result["reason"]), ("DENIED", "DESTINATION_CHANGED"))
        self.assert_empty_destination()
        self.assertEqual(list(replacement.iterdir()), [])

    def test_reparse_and_unsupported_filesystem_refuse_without_writes(self):
        def exfat(handle, unused_name, unused_size, serial, maximum, flags, buffer, length):
            buffer.value = "exFAT"
            return True

        with patch.object(storage.native, "_get_volume_info", side_effect=exfat):
            self.assertEqual(self.run_copy()["reason"], "FILESYSTEM_UNSUPPORTED")

        query = storage.native._query

        def reparse_attributes(handle, info_class, structure):
            answer = query(handle, info_class, structure)
            if info_class == storage.native._FILE_BASIC_INFO and storage._guid_path(handle).endswith("\\destination"):
                answer.attributes |= stat.FILE_ATTRIBUTE_REPARSE_POINT
            return answer

        with patch.object(storage.native, "_query", side_effect=reparse_attributes):
            result = self.run_copy()
        self.assertEqual(result["status"], "FAILED")
        self.assert_empty_destination()
        self.assertEqual(self.run_copy(destination=self.destination / "..")["reason"], "PATH_UNSUPPORTED")
        self.assert_empty_destination()

    def test_existing_final_name_is_preserved_and_stage_is_removed(self):
        existing = self.destination / self.source.name
        existing.write_bytes(b"unrelated existing entry")
        result = self.run_copy()
        self.assertEqual((result["status"], result["reason"], result["cleanup"]),
                         ("INCOMPLETE", "DESTINATION_EXISTS", "REMOVED"), result)
        self.assertEqual(result["bytes_transferred"], 0)
        self.assertEqual(existing.read_bytes(), b"unrelated existing entry")
        self.assertEqual(list(self.destination.iterdir()), [existing])

    def test_existing_staging_name_is_never_touched(self):
        existing = self.destination / ".dlp-usb-fixture.part"
        existing.write_bytes(b"unrelated existing stage name")
        with patch.object(execution.uuid, "uuid4", return_value=Mock(hex="fixture")):
            result = self.run_copy()
        self.assertEqual((result["status"], result["reason"]), ("FAILED", "STAGE_CREATE_FAILED"))
        self.assertEqual(existing.read_bytes(), b"unrelated existing stage name")
        self.assertEqual(list(self.destination.iterdir()), [existing])

    def test_short_writes_are_retried_and_zero_progress_aborts(self):
        write = storage._Stage.write
        with patch.object(storage._Stage, "write", lambda stage, data: write(stage, data[:3])):
            self.assert_transferred(self.run_copy(), self.data)
        (self.destination / self.source.name).unlink()
        with patch.object(storage._Stage, "write", return_value=0):
            result = self.run_copy()
        self.assertEqual((result["status"], result["reason"], result["cleanup"]),
                         ("INCOMPLETE", "STAGE_WRITE_FAILED", "REMOVED"))
        self.assert_empty_destination()

    def test_flush_failure_and_cooperative_cancellation_discard_staging(self):
        with patch.object(storage._Stage, "flush", side_effect=OSError("fixture flush error")):
            result = self.run_copy()
        self.assertEqual((result["status"], result["reason"], result["cleanup"]),
                         ("INCOMPLETE", "STAGE_FLUSH_FAILED", "REMOVED"))
        self.assertEqual(result["bytes_staged"], len(self.data))
        self.assert_empty_destination()

        cancel = Event()
        write = storage._Stage.write

        def write_then_cancel(stage, data):
            written = write(stage, data[:3])
            cancel.set()
            return written

        with patch.object(storage._Stage, "write", write_then_cancel):
            cancelled = self.run_copy(cancelled=cancel.is_set)
        self.assertEqual((cancelled["status"], cancelled["reason"], cancelled["cleanup"]),
                         ("INCOMPLETE", "CANCELLED", "REMOVED"))
        self.assertEqual(cancelled["bytes_staged"], 3)
        self.assert_empty_destination()

    def test_disconnect_cannot_claim_clean_removal_or_transfer(self):
        disconnected = ctypes.WinError(1117)
        with patch.object(storage._Stage, "write", side_effect=disconnected), \
                patch.object(storage._Stage, "still_staged", side_effect=disconnected):
            result = self.run_copy()
        self.assertEqual((result["status"], result["reason"], result["cleanup"]),
                         ("CLEANUP_UNCONFIRMED", "STAGE_WRITE_FAILED", "UNCONFIRMED"))
        self.assertEqual(result["publication"], "NOT_PUBLISHED")
        self.assertEqual(result["bytes_transferred"], 0)
        self.assertEqual((self.destination / result["staging_name"]).read_bytes(), b"")

    def test_unconfirmed_create_failure_never_cleans_up_by_name(self):
        disconnected = ctypes.WinError(1117)
        with (patch.object(storage._BoundDirectory, "create_stage", side_effect=disconnected),
              patch.object(storage._BoundDirectory, "stage_absent", side_effect=disconnected),
              patch.object(storage._Stage, "mark_for_removal") as remove):
            result = self.run_copy()
        self.assertEqual((result["status"], result["reason"], result["publication"], result["cleanup"]),
                         ("CLEANUP_UNCONFIRMED", "STAGE_CREATE_FAILED", "NOT_PUBLISHED", "UNCONFIRMED"))
        self.assertIsNotNone(result["staging_name"])
        remove.assert_not_called()
        self.assert_empty_destination()

    def test_destination_change_before_publish_discards_stage_from_original_directory(self):
        verify = storage._BoundDirectory.verify
        calls = 0

        def changed_at_publish(bound):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise storage.BindingError("DESTINATION_CHANGED")
            verify(bound)

        with patch.object(storage._BoundDirectory, "verify", changed_at_publish):
            result = self.run_copy()
        self.assertEqual((result["status"], result["publication"], result["cleanup"]),
                         ("INCOMPLETE", "NOT_PUBLISHED", "REMOVED"))
        self.assertEqual((result["bytes_staged"], result["bytes_transferred"]), (len(self.data), 0))
        self.assert_empty_destination()

    def test_unconfirmed_stage_close_preserves_confirmed_publication(self):
        close = storage._Stage.close

        def close_without_confirmation(stage):
            close(stage)
            return False

        with patch.object(storage._Stage, "close", close_without_confirmation):
            result = self.run_copy()
        self.assertEqual((result["status"], result["publication"], result["cleanup"]),
                         ("CLEANUP_UNCONFIRMED", "CONFIRMED", "UNCONFIRMED"))
        self.assertEqual(result["bytes_transferred"], len(self.data))
        self.assertEqual((self.destination / self.source.name).read_bytes(), self.data)

    def test_false_directory_close_preserves_publication_and_attempts_every_owned_handle(self):
        bind = storage.bind_destination
        close = storage.native._close
        tearing_down = False
        attempted = []

        @contextmanager
        def track_teardown(path):
            nonlocal tearing_down
            with bind(path) as destination:
                yield destination
                tearing_down = True

        def close_with_first_failure(handle):
            closed = close(handle)
            if tearing_down:
                attempted.append(handle)
                if len(attempted) == 1:
                    ctypes.set_last_error(6)
                    return False
            return closed

        with (patch.object(storage, "bind_destination", track_teardown),
              patch.object(storage.native, "_close", close_with_first_failure)):
            result = self.run_copy()
        self.assertEqual(len(attempted), len(PureWindowsPath(self.destination).parts))
        self.assertEqual(len(attempted), len(set(attempted)))
        self.assertEqual((result["status"], result["reason"], result["publication"], result["cleanup"]),
                         ("CLEANUP_UNCONFIRMED", "PUBLISHED", "CONFIRMED", "UNCONFIRMED"))
        self.assertEqual((result["bytes_staged"], result["bytes_transferred"]), (len(self.data), len(self.data)))
        self.assertEqual(result["cleanup_errors"], [{"reason": "DIRECTORY_HANDLE_CLOSE_FAILED", "windows_error": 6}])
        self.assertEqual((self.destination / self.source.name).read_bytes(), self.data)

    def test_exception_during_destination_teardown_keeps_confirmed_publication(self):
        bind = storage.bind_destination

        @contextmanager
        def fail_after_close(path):
            with bind(path) as destination:
                yield destination
            raise ctypes.WinError(6)

        with patch.object(storage, "bind_destination", fail_after_close):
            result = self.run_copy()
        self.assertEqual((result["status"], result["reason"], result["publication"], result["cleanup"]),
                         ("CLEANUP_UNCONFIRMED", "PUBLISHED", "CONFIRMED", "UNCONFIRMED"))
        self.assertEqual((result["bytes_staged"], result["bytes_transferred"]), (len(self.data), len(self.data)))
        self.assertEqual(result["cleanup_errors"], [{"reason": "DESTINATION_TEARDOWN_FAILED", "windows_error": 6}])
        self.assertIsNone(result["windows_error"])
        self.assertEqual((self.destination / self.source.name).read_bytes(), self.data)

    def test_destination_teardown_preserves_original_denial_or_incomplete_failure(self):
        bind = storage.bind_destination

        @contextmanager
        def fail_after_close(path):
            with bind(path) as destination:
                yield destination
            raise ctypes.WinError(6)

        with (patch.object(storage, "bind_destination", fail_after_close),
              patch.object(storage._Stage, "flush", side_effect=ctypes.WinError(1117))):
            denied = self.run_copy(get_policy=Mock(return_value={
                **self.request, "applicable_policies": [policy(pattern="clean")],
            }))
            incomplete = self.run_copy()
        self.assertEqual(denied["assessment"]["decision"], "WOULD_DENY")
        for result, reason, staged, error in ((denied, "POLICY_BLOCK", 0, None),
                                              (incomplete, "STAGE_FLUSH_FAILED", len(self.data), 1117)):
            with self.subTest(reason=reason):
                self.assertEqual((result["status"], result["reason"], result["windows_error"]),
                                 ("CLEANUP_UNCONFIRMED", reason, error))
                self.assertEqual((result["publication"], result["bytes_staged"], result["bytes_transferred"]),
                                 ("NOT_PUBLISHED", staged, 0))
                self.assertEqual(result["cleanup"], "UNCONFIRMED")
                self.assertEqual(result["cleanup_errors"], [{"reason": "DESTINATION_TEARDOWN_FAILED", "windows_error": 6}])
        self.assert_empty_destination()

    def test_source_read_failure_keeps_original_windows_error_when_ancestor_close_fails(self):
        close = storage.native._close
        reading = False
        failed = False

        def fail_read(handle):
            nonlocal reading
            reading = True
            raise ctypes.WinError(1117)

        def fail_one_close(handle):
            nonlocal failed
            closed = close(handle)
            if reading and not failed:
                failed = True
                ctypes.set_last_error(6)
                return False
            return closed

        with (patch.object(storage.native, "_file_version", fail_read),
              patch.object(storage.native, "_close", fail_one_close)):
            result = self.run_copy()
        self.assertEqual((result["status"], result["reason"], result["windows_error"]),
                         ("CLEANUP_UNCONFIRMED", "SOURCE_UNAVAILABLE", 1117))
        self.assertEqual(result["cleanup_errors"], [{"reason": "DIRECTORY_HANDLE_CLOSE_FAILED", "windows_error": 6}])
        self.assertEqual(result["bytes_transferred"], 0)
        self.assert_empty_destination()

    def test_verification_handle_close_failure_preserves_staging_result(self):
        verify = storage._BoundDirectory.verify
        calls = 0

        def close_failure_before_publish(bound):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise storage.DirectoryCloseError((6,))
            verify(bound)

        with patch.object(storage._BoundDirectory, "verify", close_failure_before_publish):
            result = self.run_copy()
        self.assertEqual((result["status"], result["reason"], result["publication"]),
                         ("CLEANUP_UNCONFIRMED", "DESTINATION_RECHECK_FAILED", "NOT_PUBLISHED"))
        self.assertEqual((result["bytes_staged"], result["bytes_transferred"]), (len(self.data), 0))
        self.assertEqual(result["cleanup_errors"], [{"reason": "DIRECTORY_HANDLE_CLOSE_FAILED", "windows_error": 6}])
        self.assertIsNone(result["staging_name"])
        self.assert_empty_destination()

    def test_cleanup_error_preserves_unrelated_files(self):
        unrelated = self.destination / "unrelated.txt"
        unrelated.write_bytes(b"keep this")
        with patch.object(storage._Stage, "flush", side_effect=OSError("flush failed")), \
                patch.object(storage._Stage, "mark_for_removal", side_effect=PermissionError("fixture")):
            result = self.run_copy()
        self.assertEqual((result["status"], result["cleanup"]), ("CLEANUP_UNCONFIRMED", "UNCONFIRMED"))
        self.assertEqual(unrelated.read_bytes(), b"keep this")
        self.assertEqual((self.destination / result["staging_name"]).read_bytes(), self.data)
        self.assertFalse((self.destination / self.source.name).exists())

    def test_uncertain_publication_never_deletes_the_published_entry(self):
        publish = storage._Stage.publish

        def publish_then_disconnect(stage, name):
            publish(stage, name)
            raise ctypes.WinError(1117)

        with patch.object(storage._Stage, "publish", publish_then_disconnect):
            result = self.run_copy()
        self.assertEqual((result["status"], result["publication"]), ("CLEANUP_UNCONFIRMED", "UNCONFIRMED"))
        self.assertIsNone(result["bytes_transferred"])
        self.assertEqual((self.destination / self.source.name).read_bytes(), self.data)

    def test_handles_are_closed_after_success_denial_and_write_failure(self):
        native = storage.native
        absolute_open, relative_open, close, binary_stream = (
            native._open_absolute, native._open_relative, native._close, native._binary_stream,
        )
        opened, closed = Counter(), Counter()

        def record_open(function):
            def record(*args, **kwargs):
                handle = function(*args, **kwargs)
                opened[handle] += 1
                return handle
            return record

        def record_close(handle):
            closed[handle] += 1
            return close(handle)

        @contextmanager
        def record_stream(handle):
            try:
                with binary_stream(handle) as stream:
                    yield stream
            finally:
                closed[handle] += 1

        with patch.object(native, "_open_absolute", record_open(absolute_open)), \
                patch.object(native, "_open_relative", record_open(relative_open)), \
                patch.object(native, "_close", record_close), patch.object(native, "_binary_stream", record_stream):
            self.assert_transferred(self.run_copy(), self.data)
            (self.destination / self.source.name).unlink()
            denied = self.run_copy(get_policy=Mock(return_value={
                **self.request, "applicable_policies": [policy(pattern="clean")],
            }))
            self.assertEqual(denied["status"], "DENIED")
            with patch.object(storage._Stage, "write", side_effect=OSError("fixture write failure")):
                self.assertEqual(self.run_copy()["status"], "INCOMPLETE")
        self.assertTrue(opened)
        self.assertEqual(opened, closed)
        self.assert_empty_destination()

    def test_cli_requires_explicit_execute_flag(self):
        output = io.StringIO()
        args = [str(self.source), str(self.destination), "--config", "synthetic.ini"]
        with patch.object(usb_managed_copy, "read_policy_from_config", return_value=self.request), \
                redirect_stdout(output):
            usb_managed_copy.main(args)
        self.assertIs(json.loads(output.getvalue())["dry_run"], True)
        self.assert_empty_destination()
        output = io.StringIO()
        client = Mock()
        client.get_policy.return_value = self.request
        with (patch.object(usb_managed_copy, "policy_client_from_config", return_value=client),
              patch.object(usb_copy_reporting, "report_managed_usb_copy", return_value={}) as report,
              redirect_stdout(output)):
            usb_managed_copy.main([*args, "--execute"])
        self.assert_transferred(json.loads(output.getvalue()), self.data)
        report.assert_called_once()

    def test_shared_create_and_open_preserve_legacy_fixture_cleanup(self):
        with patch.object(storage.native, "local_fixture_volume", return_value=self.volume):
            with storage.native.temporary_fixture(self.root) as fixture:
                owned_root = fixture.path
                self.assertIsNotNone(fixture.write_new("synthetic.txt", b"legacy fixture"))
                self.assertTrue((owned_root / "synthetic.txt").is_file())
        self.assertFalse(owned_root.exists())
        self.assertEqual(self.source.read_bytes(), self.data)


if __name__ == "__main__":
    unittest.main()
