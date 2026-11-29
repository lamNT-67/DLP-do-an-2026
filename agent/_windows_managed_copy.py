"""Windows handles for one local NTFS managed copy."""

from contextlib import contextmanager
import ctypes as ct
from ctypes import wintypes as wt
from pathlib import PureWindowsPath
import re

import _windows_dry_run as native
from usb_preflight import _VOLUME_NAME


_DIRECTORY_ACCESS = native._FILE_TRAVERSE | native._FILE_READ_ATTRIBUTES
_DIRECTORY_FLAGS = native._FILE_FLAG_BACKUP_SEMANTICS | native._OPEN_REPARSE_POINT
_GENERIC_WRITE = 0x40000000
_FILE_RENAME_INFORMATION = 10
_FILE_DISPOSITION_INFO = 4
_MAX_PATH_COMPONENTS = 64


class BindingError(ValueError):
    """An execution path could not be safely bound to an ordinary local object."""


class DirectoryCloseError(OSError):
    """One or more directory close attempts could not be confirmed."""

    def __init__(self, windows_errors):
        super().__init__("Directory handle closure could not be confirmed")
        self.windows_errors = tuple(windows_errors)


@contextmanager
def _owned_directory_handles():
    handles = []
    operation_error = None
    try:
        yield handles
    except BaseException as error:
        operation_error = error
        raise
    finally:
        failures = []
        for handle in reversed(handles):
            try:
                if not native._close(handle):
                    failures.append(ct.get_last_error() or None)
            except (Exception, KeyboardInterrupt) as error:
                failures.append(getattr(error, "winerror", None))
        if failures:
            raise DirectoryCloseError(failures) from operation_error


class _RenameInformation(ct.Structure):
    _fields_ = [
        ("replace_if_exists", wt.BOOLEAN), ("root_directory", wt.HANDLE),
        ("file_name_length", wt.ULONG), ("file_name", wt.WCHAR * 1),
    ]


_final_path = native._bind(native._kernel32, "GetFinalPathNameByHandleW", wt.DWORD,
                           wt.HANDLE, wt.LPWSTR, wt.DWORD, wt.DWORD)
_write = native._bind(native._kernel32, "WriteFile", wt.BOOL,
                      wt.HANDLE, wt.LPCVOID, wt.DWORD, ct.POINTER(wt.DWORD), wt.LPVOID)
_flush = native._bind(native._kernel32, "FlushFileBuffers", wt.BOOL, wt.HANDLE)
_set_file_info = native._bind(native._kernel32, "SetFileInformationByHandle", wt.BOOL,
                              wt.HANDLE, ct.c_int, wt.LPVOID, wt.DWORD)
_nt_set_file_info = native._bind(native._ntdll, "NtSetInformationFile", wt.LONG,
                                 wt.HANDLE, ct.POINTER(native._IoStatusBlock),
                                 wt.LPVOID, wt.ULONG, ct.c_int)


def _ordinary_name(name):
    return (native._is_component(name) and not PureWindowsPath(name).is_reserved()
            and not any(c in '<>"|?*' or ord(c) < 32 for c in name))


def _local_path(path):
    path = PureWindowsPath(path)
    if (not re.fullmatch(r"[A-Za-z]:\\", path.anchor) or len(path.parts) - 1 > _MAX_PATH_COMPONENTS
            or not all(map(_ordinary_name, path.parts[1:]))):
        raise BindingError("PATH_UNSUPPORTED")
    return path


def _guid_path(handle):
    result = ct.create_unicode_buffer(32768)
    size = _final_path(handle, result, len(result), 1)  # VOLUME_NAME_GUID
    if size == 0:
        raise ct.WinError(ct.get_last_error())
    if size >= len(result) or _VOLUME_NAME.match(result.value) is None:
        raise BindingError("VOLUME_ID_UNAVAILABLE")
    return result.value


@contextmanager
def _directory_chain(path):
    """Open one component at a time and retain the ordinary ancestor objects."""
    if native._get_drive_type(path.anchor) not in {2, 3}:  # Local removable or fixed.
        raise BindingError("VOLUME_UNSUPPORTED")
    with _owned_directory_handles() as handles:
        current = native._open_absolute(path.anchor, _DIRECTORY_ACCESS, _DIRECTORY_FLAGS,
                                        share=native._SHARE_READ)
        handles.append(current)
        native._require_directory(current)
        root = _guid_path(current)
        match = _VOLUME_NAME.fullmatch(root.removesuffix("\\"))
        if match is None:
            raise BindingError("VOLUME_ROOT_UNVERIFIED")
        volume_id = match[1].casefold() + "\\"

        fs = ct.create_unicode_buffer(32)
        if not native._get_volume_info(current, None, 0, None, None, None, fs, len(fs)):
            raise ct.WinError(ct.get_last_error())
        if fs.value != "NTFS":
            raise BindingError("FILESYSTEM_UNSUPPORTED")

        identities = [native._identity(current)]
        for name in path.parts[1:]:
            current = native._open_relative(current, name, _DIRECTORY_ACCESS, native._SHARE_READ,
                                            directory=True, dont_reparse=True)
            handles.append(current)
            native._require_directory(current)
            identity = native._identity(current)
            if identity[0] != identities[0][0]:
                raise BindingError("VOLUME_CHANGED")
            identities.append(identity)
        yield current, volume_id, tuple(identities)


def read_source_snapshot(path, limit):
    """Read bounded immutable bytes through a single regular-file handle."""
    path = _local_path(path)
    if path == path.parent:
        raise BindingError("SOURCE_NOT_FILE")
    with _directory_chain(path.parent) as (parent, _, _):
        access = native._FILE_READ_DATA | native._FILE_READ_ATTRIBUTES
        handle = native._open_relative(parent, path.name, access, native._SHARE_READ,
                                       directory=False, dont_reparse=True)
        with native._binary_stream(handle) as stream:
            version = native._file_version(handle)
            if version is None:
                raise BindingError("SOURCE_NOT_FILE")
            size = version[2]
            if not 0 <= size <= limit:
                raise BindingError("SOURCE_SIZE_LIMIT")
            data = stream.read(size + 1)
            if len(data) != size or native._file_version(handle) != version:
                raise BindingError("SOURCE_CHANGED")
            return data


class _BoundDirectory:
    def __init__(self, path, handle, volume_id, identities):
        self._path = path
        self._handle = handle
        self.volume_id = volume_id
        self._identities = identities

    def verify(self):
        # The original handles stay open during this separate namespace check.
        with _directory_chain(self._path) as (_, volume_id, identities):
            native._require_directory(self._handle)
            if (volume_id != self.volume_id or identities != self._identities
                    or native._identity(self._handle) != self._identities[-1]):
                raise BindingError("DESTINATION_CHANGED")

    def create_stage(self, name):
        if not _ordinary_name(name):
            raise BindingError("STAGE_NAME_UNSUPPORTED")
        handle = native._open_relative(self._handle, name,
                                       _GENERIC_WRITE | native._FILE_READ_ATTRIBUTES | native._DELETE,
                                       0, directory=False, create=True, dont_reparse=True)
        return _Stage(handle, self._handle, name)

    def stage_absent(self, name):
        try:
            handle = native._open_relative(self._handle, name, native._FILE_READ_ATTRIBUTES, native._SHARE_ALL,
                                           directory=False, dont_reparse=True)
        except OSError as error:
            return getattr(error, "winerror", None) == 2  # File not found.
        native._close(handle)
        return False


@contextmanager
def bind_destination(path):
    selected = _local_path(path)
    with _directory_chain(selected) as (handle, volume_id, identities):
        yield _BoundDirectory(selected, handle, volume_id, identities)


class _Stage:
    def __init__(self, handle, directory, name):
        self._handle = handle
        self._directory = directory
        self._name = name

    def write(self, data):
        written = wt.DWORD()
        if not _write(self._handle, data, len(data), ct.byref(written), None):
            raise ct.WinError(ct.get_last_error())
        return written.value

    def flush(self):
        if not _flush(self._handle):
            raise ct.WinError(ct.get_last_error())

    def publish(self, name):
        if not _ordinary_name(name) or name.casefold() == self._name.casefold():
            raise BindingError("DESTINATION_NAME_UNSUPPORTED")
        if not self.still_staged():
            raise BindingError("STAGE_IDENTITY_UNVERIFIED")
        encoded = name.encode("utf-16-le")
        offset = _RenameInformation.file_name.offset
        buffer = ct.create_string_buffer(ct.sizeof(_RenameInformation) + len(encoded))
        rename = _RenameInformation.from_buffer(buffer)
        rename.file_name_length = len(encoded)
        ct.memmove(ct.addressof(buffer) + offset, encoded, len(encoded))
        # A simple name and null root rename within the staging file's own directory.
        # The zero-initialized replace flag preserves any existing entry.
        status = _nt_set_file_info(self._handle, ct.byref(native._IoStatusBlock()),
                                   buffer, len(buffer), _FILE_RENAME_INFORMATION)
        if status != 0:
            raise ct.WinError(native._to_winerror(status))

    def still_staged(self):
        # Check the live entry relative to the pinned directory. The opened name
        # cached for the original handle cannot establish what a rename published.
        try:
            probe = native._open_relative(self._directory, self._name, native._FILE_READ_ATTRIBUTES,
                                          native._SHARE_ALL, directory=False, dont_reparse=True)
        except OSError as error:
            if getattr(error, "winerror", None) == 2:
                return False
            raise
        try:
            return native._identity(probe) == native._identity(self._handle)
        finally:
            native._close(probe)

    def mark_for_removal(self):
        delete = wt.BOOLEAN(True)
        if not _set_file_info(self._handle, _FILE_DISPOSITION_INFO, ct.byref(delete), ct.sizeof(delete)):
            raise ct.WinError(ct.get_last_error())

    def close(self):
        return bool(native._close(self._handle))
