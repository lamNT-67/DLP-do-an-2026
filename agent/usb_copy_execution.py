"""Execute one approved managed USB copy using a fresh assessment and bound handles."""

from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import uuid

from usb_managed_copy import _assess_admission, _fetch_policy, _inspect_request


MAX_SOURCE_BYTES = 16 * 1024 * 1024
_WRITE_CHUNK = 1024 * 1024


class _Cancelled(Exception):
    pass


def _check_cancelled(cancelled):
    if cancelled is not None and cancelled():
        raise _Cancelled


def _policy_basis(response, status):
    # Capture the relevant records before a later fetch can change the response.
    return json.dumps([response["usb_whitelist"], status.get("policies", [])], sort_keys=True)


def _stage_absent(bound, name):
    try:
        return bound.stage_absent(name)
    except (OSError, ValueError, KeyboardInterrupt):
        return False


def _note_cleanup_failure(result, reason, windows_errors):
    result.update(status="CLEANUP_UNCONFIRMED", cleanup="UNCONFIRMED")
    result["cleanup_errors"].extend({"reason": reason, "windows_error": code} for code in windows_errors)


@contextmanager
def _execution_destination(storage, destination, result):
    handles = ExitStack()
    try:
        yield handles.enter_context(storage.bind_destination(destination))
    finally:
        # Teardown has its own error path and does not replace the operation outcome.
        try:
            handles.close()
        except storage.DirectoryCloseError as error:
            _note_cleanup_failure(result, "DIRECTORY_HANDLE_CLOSE_FAILED", error.windows_errors)
        except (Exception, KeyboardInterrupt) as error:
            _note_cleanup_failure(result, "DESTINATION_TEARDOWN_FAILED", (getattr(error, "winerror", None),))


def _transfer(bound, name, data, result, cancelled):
    from _windows_managed_copy import DirectoryCloseError

    stage_name = f".dlp-usb-{uuid.uuid4().hex}.part"
    try:
        _check_cancelled(cancelled)
        stage = bound.create_stage(stage_name)
    except _Cancelled:
        result.update(status="FAILED", reason="CANCELLED")
        return
    except KeyboardInterrupt:
        # An asynchronous interrupt during creation can obscure the outcome.
        result.update(status="CLEANUP_UNCONFIRMED", reason="CANCELLED", cleanup="UNCONFIRMED",
                      staging_name=stage_name)
        return
    except (OSError, ValueError) as error:
        code = getattr(error, "winerror", None)
        result.update(status="FAILED", reason="STAGE_CREATE_FAILED", windows_error=code)
        if isinstance(error, OSError) and code not in {80, 183} and not _stage_absent(bound, stage_name):
            result.update(status="CLEANUP_UNCONFIRMED", cleanup="UNCONFIRMED", staging_name=stage_name)
        return

    result.update(status="INCOMPLETE", staging_name=stage_name)
    failure = "STAGE_WRITE_FAILED"
    marked = False
    directory_error = None
    try:
        while result["bytes_staged"] < len(data):
            _check_cancelled(cancelled)
            offset = result["bytes_staged"]
            chunk = data[offset:offset + _WRITE_CHUNK]
            written = stage.write(chunk)
            if not 0 < written <= len(chunk):
                raise OSError("The destination did not report valid write progress")
            result["bytes_staged"] += written

        _check_cancelled(cancelled)
        failure = "STAGE_FLUSH_FAILED"
        stage.flush()
        failure = "DESTINATION_RECHECK_FAILED"
        bound.verify()
        _check_cancelled(cancelled)
        failure = "PUBLISH_FAILED"
        result.update(publication="UNCONFIRMED", bytes_transferred=None)
        stage.publish(name)
        result.update(status="TRANSFERRED", reason="PUBLISHED", publication="CONFIRMED",
                      bytes_transferred=len(data), staging_name=None)
    except (OSError, ValueError, _Cancelled, KeyboardInterrupt) as error:
        if isinstance(error, DirectoryCloseError):
            directory_error = error
            error = error.__cause__ or error
        code = getattr(error, "winerror", None)
        if isinstance(error, (_Cancelled, KeyboardInterrupt)):
            result["reason"] = "CANCELLED"
        elif failure == "PUBLISH_FAILED" and code in {80, 183}:  # Existing file or directory.
            result.update(reason="DESTINATION_EXISTS", publication="NOT_PUBLISHED", bytes_transferred=0)
        else:
            result["reason"] = failure
        result["windows_error"] = code
    finally:
        try:
            if result["publication"] != "CONFIRMED" and stage.still_staged():
                result.update(publication="NOT_PUBLISHED", bytes_transferred=0)
                stage.mark_for_removal()
                marked = True
        except (OSError, ValueError, KeyboardInterrupt):
            pass
        finally:
            try:
                closed = stage.close()
            except (OSError, KeyboardInterrupt):
                closed = False

        if result["publication"] == "CONFIRMED":
            if not closed:
                result.update(status="CLEANUP_UNCONFIRMED", reason="STAGE_HANDLE_CLOSE_FAILED", cleanup="UNCONFIRMED")
        elif marked and closed and _stage_absent(bound, stage_name):
            result.update(cleanup="REMOVED", staging_name=None)
        else:
            result.update(status="CLEANUP_UNCONFIRMED", cleanup="UNCONFIRMED")
        if directory_error is not None:
            _note_cleanup_failure(result, "DIRECTORY_HANDLE_CLOSE_FAILED", directory_error.windows_errors)


def execute_managed_usb_copy(source, destination, *, get_policy, cancelled=None):
    """Execute a single copy. The caller supplies a fresh policy provider, not a prior decision."""
    result = {
        "dry_run": False,
        "status": "DENIED",
        "reason": None,
        "assessment": None,
        "boundary_admission": None,
        "source_size": None,
        "source_sha256": None,
        "destination_name": None,
        "staging_name": None,
        "bytes_staged": 0,
        "bytes_transferred": 0,
        "publication": "NOT_PUBLISHED",
        "cleanup": "NOT_NEEDED",
        "cleanup_errors": [],
        "windows_error": None,
    }
    try:
        _check_cancelled(cancelled)
        response = _fetch_policy(get_policy)
        assessment, status = _assess_admission(destination, response)
        result.update(assessment=assessment, reason=assessment["reason"])
        if status is None:
            return result
        basis = _policy_basis(response, status)
        _check_cancelled(cancelled)
    except (_Cancelled, KeyboardInterrupt):
        result.update(status="FAILED", reason="CANCELLED")
        return result

    import _windows_managed_copy as storage

    phase = "DESTINATION_BIND_FAILED"
    try:
        with _execution_destination(storage, destination, result) as bound:
            if bound.volume_id != assessment["admission"]["volume_id"]:
                result.update(reason="DESTINATION_CHANGED")
                return result
            phase = "SOURCE_UNAVAILABLE"
            source_path = os.fspath(source)
            if not isinstance(source_path, str) or not source_path:
                raise ValueError("Expected a source path")
            source_path = os.path.abspath(source_path)
            data = storage.read_source_snapshot(source_path, MAX_SOURCE_BYTES)
            name = Path(source_path).name
            result.update(source_size=len(data), source_sha256=hashlib.sha256(data).hexdigest(),
                          destination_name=name)
            _check_cancelled(cancelled)
            phase = "INSPECTION_FAILED"
            _inspect_request(assessment, status, source_path, destination, source_bytes=data)
            if assessment["decision"] != "WOULD_ALLOW":
                result["reason"] = assessment["reason"]
                return result

            _check_cancelled(cancelled)
            phase = "DESTINATION_RECHECK_FAILED"
            fresh = _fetch_policy(get_policy)
            boundary, fresh_status = _assess_admission(destination, fresh)
            result["boundary_admission"] = boundary["admission"]
            if fresh_status is None:
                result["reason"] = boundary["reason"]
                return result
            if boundary["admission"]["volume_id"] != bound.volume_id:
                result["reason"] = "DESTINATION_CHANGED"
                return result
            if _policy_basis(fresh, fresh_status) != basis:
                result["reason"] = "POLICY_CHANGED"
                return result
            bound.verify()
            _transfer(bound, name, data, result, cancelled)
    except (OSError, TypeError, ValueError, _Cancelled, KeyboardInterrupt) as error:
        if isinstance(error, storage.DirectoryCloseError):
            _note_cleanup_failure(result, "DIRECTORY_HANDLE_CLOSE_FAILED", error.windows_errors)
            error = error.__cause__ or error
        if result["publication"] == "CONFIRMED":
            if not result["cleanup_errors"]:
                _note_cleanup_failure(result, "POST_PUBLICATION_FAILED", (getattr(error, "winerror", None),))
            return result
        if isinstance(error, (_Cancelled, KeyboardInterrupt)):
            result.update(status="FAILED", reason="CANCELLED")
        elif isinstance(error, storage.BindingError):
            result.update(status="DENIED" if str(error) == "DESTINATION_CHANGED" else "FAILED", reason=str(error))
        else:
            result.update(status="FAILED", reason=phase, windows_error=getattr(error, "winerror", None))
        if result["cleanup_errors"]:
            result["status"] = "CLEANUP_UNCONFIRMED"
    return result
