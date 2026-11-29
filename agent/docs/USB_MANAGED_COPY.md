# Managed USB copy

Increment 2A evaluates one explicit request with an existing source file and an existing Windows destination directory. In an authorized Windows lab, run it with a registered agent configuration.

```powershell
python -B agent/usb_managed_copy.py 'C:\Lab\sample.txt' 'E:\Transfer' --config 'C:\Lab\agent.ini'
```

Each request fetches one fresh policy response with the existing agent policy client. The same response supplies both whitelist admission and the applicable policies. The command prints a JSON diagnostic and exits with code 0 for either decision. Python callers can supply a fresh policy fetch using `dry_run_managed_usb_copy(source, destination, get_policy=...)`. [USB preflight and standard-user privileges](USB_PREFLIGHT.md)

## Decision matrix

Admission, snapshot validation, and source selection run in order. A refusal at any of those checks skips inspection. Once inspection starts, the engine evaluates every applicable USB policy.

| Condition | Dry-run decision and evidence |
|---|---|
| Whitelist status is `UNLISTED`, `IDENTITY_UNKNOWN`, or `WHITELIST_UNAVAILABLE` | `WOULD_DENY` with that status and any destination diagnostic. Source policy evaluation is skipped. |
| Whitelist status is `LISTED` | Device admission succeeds. Evaluate the policy snapshot and source before making a dry-run decision. |
| Applicable policy list is absent or null | `WOULD_DENY` with `POLICY_UNAVAILABLE`. |
| Applicable policy list or any record is malformed | `WOULD_DENY` with `POLICY_INVALID`. |
| Valid empty policy list or valid list with no USB policies | With an existing regular source file, `WOULD_ALLOW` with the engine's `NOT_GOVERNED` result. |
| Source path is unavailable or identifies a nonregular file | `WOULD_DENY` with `SOURCE_UNAVAILABLE` or `SOURCE_NOT_FILE`. |
| Engine policy verdict is `BLOCK` | `WOULD_DENY` with `POLICY_BLOCK` and the winning policy's original reason. |
| A BLOCK policy required content inspection and its coverage is below `FULL` | `WOULD_DENY` with `REQUIRED_INSPECTION_INCOMPLETE` and that policy's ID when the engine winner permits the request. |
| Engine verdict is `LOG` or `ALLOW` and every required inspection completed | `WOULD_ALLOW`. Preserve the original verdict, including `LOG` for report-only and low-confidence detections. |

## Policy evidence

The existing USB policy engine evaluates each applicable policy with its own content rules, exceptions, and file-type controls. USB rules apply across filename extensions. The engine retains `BLOCK > LOG > ALLOW` precedence and breaks eligible ties in string order of policy ID. The dry run uses the first incomplete required policy in that same order when it needs to refuse a request the engine otherwise permits. [Content Inspection Engine](CONTENT_INSPECTION.md#2-pipeline-xử-lý-một-file)

The dry-run coverage requirement applies independently to a BLOCK policy that has content rules and reaches the content inspection path. Explicit file and location exceptions and conclusive file-type or ruleless outcomes retain their engine verdicts. When the engine exits early, its coverage can be `PARTIAL` with stages marked `NOT_RUN`. The `requires_full_inspection` field describes whether that coverage matters to the dry-run gate. REPORT_ONLY inspection remains advisory.

`admission` records device membership and its diagnostic. `policy_verdict` contains the engine's winning result, while `policy_evidence` lists each USB policy's original reason, verdict, matched rule IDs, detection status, confidence when a rule matched, and coverage by stage. A content match can coexist with incomplete coverage. `decision_policy_id` identifies the policy responsible for the dry-run decision and can differ from the engine winner. The command emits dry-run evidence to standard output and leaves transfer and enforcement reporting to the eventual execution path.

## Limitations and lab acceptance

The result describes the state observed during this request. Policy, source bytes, and destination mapping can change between checks or after the result. The policy client uses the existing server contract, and preflight's 15-second timeout applies to its PowerShell subprocess. Local Windows metadata and source reads are synchronous. Serial membership leaves hardware authenticity unverified. The engine's extraction, size, and scan limits still apply. A would-allow decision describes policy evaluation. Actual source readability and destination access must be established for a transfer.

The dry run reads source data as needed and leaves the selected destination contents intact. Its scope is the explicit request. Explorer and arbitrary application writes are outside this path.

Native acceptance remains pending with real USB media on an authorized personal Windows lab. Under a standard user, verify destination preflight and policy fetch, listed and unlisted media, representative allow and refusal results, and preservation of destination contents. Include an unsupported or unreadable source and a destination remount or drive-letter change. Capture Windows and Python versions and the JSON outcomes.

## Increment 2B execution

The command above remains the default dry run. Run the following command only in the authorized personal Windows lab to execute one copy with the source filename in the selected destination directory.

```powershell
python -B agent/usb_managed_copy.py 'C:\Lab\sample.txt' 'E:\Transfer' --config 'C:\Lab\agent.ini' --execute
```

Execution applies the same admission and inspection rules using a new request. It binds the destination after initial volume admission and captures the source through a single ordinary file handle with write and delete sharing withheld. A file ID and metadata check bracket the read. The source must be readable even under a ruleless allow or an exception. The immutable snapshot is limited to 16 MiB, and the engine and writer both use those captured bytes. A subsequent source replacement leaves the captured bytes unchanged. The original file remains intact.

The writer supports ordinary drive-qualified local NTFS paths up to 64 components deep. It opens one destination component at a time without following reparse points and retains the directory chain handles with write and delete sharing withheld. The opened volume GUID must match the admitted volume. Before creating a file, it fetches another policy response, repeats whitelist admission, compares the USB policy and whitelist records, and rechecks the volume and directory IDs against the bound handles. Record changes cause refusal, including a change in list order. [Handle-relative open](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile)

The writer creates a unique `.dlp-usb-*.part` entry relative to the bound directory with exclusive create. Writes use chunks of at most 1 MiB and advance by the number of bytes Windows confirms. It flushes the staging handle, rechecks the destination binding, and publishes by renaming through that file's handle to a single name in the same directory. The rename uses the no-replacement option. Failed operations attempt cleanup through the staging handle only after a handle-relative lookup confirms the staging name still belongs to that same file. Cleanup is confirmed after the handle closes and an anchored lookup finds the staging name absent. [Same-directory rename](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information) · [Handle-based file disposition](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_disposition_info)

| Execution status | Observed outcome |
|---|---|
| `DENIED` | Admission, policy evaluation, or the pre-write identity check refused the request. Zero destination writes. |
| `FAILED` | An operational error or cancellation stopped execution before confirmed staging creation. |
| `TRANSFERRED` | Windows confirmed all writes, a flush, and no-replacement publication. |
| `INCOMPLETE` | Staging began, publication did not complete, and staging removal was confirmed. Includes filename collisions, a mid-operation cancellation, and write or flush failures with confirmed cleanup. |
| `CLEANUP_UNCONFIRMED` | Execution could not confirm staging absence, staging removal, or handle closure. The `publication` field states what is known about the final entry. |

`bytes_staged` counts acknowledged writes. `bytes_transferred` is the published byte count on confirmed publication, zero when publication is known to have failed, or null when publication is uncertain. `source_sha256` identifies the immutable snapshot. It supports later comparison with the destination and is independent of destination read-back. The JSON includes the initial assessment and the write-boundary admission when reached. The command exits with code 0 after producing a structured result. Callers should read `status` and `publication`.

Execution attempts every owned directory close and records failures separately in `cleanup_errors`, with Windows error codes where available. An unconfirmed directory teardown preserves the original operation `reason`, `windows_error`, `publication`, and byte counts. For example, a confirmed publication followed by a failed directory close retains `publication=CONFIRMED` and its transferred-byte count with `status=CLEANUP_UNCONFIRMED`.

### Execution limits

The selection becomes bound when the directory handles are opened. Policy can change after the last fetch, and drive mappings can change after a check. Even in that interval, the staging and rename operations remain bound to the original directory. A detach or I/O error can leave publication or cleanup unconfirmed. Flush and publication acknowledgments are the observed operating system results. Power loss, process termination, and media failure can leave a staging file. Automatic recovery of leftovers is outside this increment.

Ctrl+C requests cancellation between synchronous operations. It can take effect after an in-flight policy or Windows call returns. The writer covers the explicit command. Explorer, other application writes, non-NTFS media, and paths through junctions or mounted folders are outside its execution scope. Media serials still serve as administrative identifiers.

### Native acceptance checklist

- On an authorized personal Windows lab under a standard user, confirm both policy fetches, storage-provider access, stable USB volume and directory IDs, and normal filesystem write and rename permissions.
- Use disposable NTFS USB media and synthetic files. Verify a clean copy and a REPORT_ONLY copy by checking output bytes and SHA-256. Verify BLOCK, incomplete inspection, unlisted media, and policy revocation produce no destination changes.
- Exercise reinsertion under another letter, junction rejection, an existing final filename, cancellation, and a device disconnect during staging. Check that unrelated entries and source files survive and compare any remaining staging entry with the JSON publication and cleanup evidence.
- Record Windows and Python versions, media layout, account privilege level, test commands, structured results, and observed filesystem contents.

### Increment 3 reporting boundary

Consume the structured execution result after the local operation. Map confirmed publication and policy denial to truthful server events, retain operational and unconfirmed outcomes as separate evidence, and record delivery acknowledgment independently from the transfer result.
