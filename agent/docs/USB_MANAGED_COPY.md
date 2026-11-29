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

`admission` records device membership and its diagnostic. `policy_verdict` contains the engine's winning result, while `policy_evidence` lists each USB policy's original reason, verdict, matched rule IDs, detection status, confidence when a rule matched, and coverage by stage. A content match can coexist with incomplete coverage. `decision_policy_id` identifies the policy responsible for the dry-run decision and can differ from the engine winner. The command emits dry-run evidence to standard output. The execution journal and transfer reports require `--execute`.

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

## Increment 3 reporting

After execution and handle teardown, the command audits the observed outcome and makes at most one eligible POST to `agent_report.php` with exit point `USB`. One registered configuration supplies the client for both fresh policy reads and reporting. The command adds a `reporting` object to the result. The execution fields retain their original meanings.

| Execution evidence | Server action |
|---|---|
| Definitive `UNLISTED` refusal with zero destination writes | `BLOCKED_TRANSFER` with a null policy ID and no matched rules. A write-boundary refusal uses the fresh admission. |
| Definitive policy refusal with zero destination writes | `BLOCKED_TRANSFER` for a confirmed content match, an explicit file-type block, or an unconditional USB policy block. Use the deciding policy and its matched rules. |
| Confirmed publication with original `ALLOW` verdict | `ALLOWED`. A valid ungoverned result has a null policy ID. |
| Confirmed publication with original `LOG` verdict | `LOGGED` with the winning policy and its matched rules. This includes report-only and low-confidence detections that permit transfer. |
| `CLEANUP_UNCONFIRMED` | Confirmed publication keeps its transfer action. Confirmed pre-write refusals keep their refusal action. Cleanup evidence remains local. Uncertain publication stays local. |
| Incomplete required inspection, engine refusal due solely to uninspectable content, unknown identity, unavailable or changed policy data, operational failure, or incomplete transfer | Local diagnostics only. |
| Managed-copy dry run | JSON diagnostics on standard output. |

### Local journal and delivery

Windows stores `execution.jsonl` and `delivery.jsonl` in `%LOCALAPPDATA%\DLP\usb-audit` for the current user. The journal requires an ordinary profile on a verified fixed, non-USB NTFS system volume. The command holds directory handles during each append, rejects reparse points and multiply linked files, and writes through the validated append-only file handle. Before creating a journal entry or appending to it, the command verifies overlap by filesystem identity, including when a path uses a short name. It uses source metadata for this check. Overlap, unresolved identities, and journal write failures leave the affected `local_audit` or `delivery_audit` status `UNCONFIRMED`. The copy and any eligible submission retain their own outcomes.

The execution record contains an event UUID, UTC timestamp, actual status and reason, admission results, the deciding policy and matched rules where applicable, the original verdict and per-policy inspection coverage, snapshot SHA-256, acknowledged staging and published bytes, publication and cleanup state, and available Windows error codes. A generated staging filename can identify an unresolved staging entry. The delivery record uses the same event UUID and includes the server log ID after acknowledgment. The records omit source and destination paths, USB serials, file content, rule patterns, credentials, API tokens, and raw policy or response bodies.

`ACKNOWLEDGED` requires HTTP 201 with `status: "ok"` and a positive integer log ID. An HTTP error, malformed acknowledgment, or timeout leaves delivery `UNACKNOWLEDGED`. A lost response can leave an already stored server row. The command disables report redirects and performs one submission attempt, with no automatic retries or journal replay. Other delivery states include `LOCAL_ONLY` for outcomes with no truthful server action, `NOT_CONFIGURED` for an eligible result without a configured client, and `NOT_REPRESENTABLE` when the matched rule IDs exceed the API's 255-character limit. In the last case the complete rule IDs remain in the local event.

The POST sends the registered hostname, original policy attribution, matched rules and available confidence, timestamp, source snapshot hash when available, and the fixed destination label `Managed USB copy`. The current API stores the USB action and supported metadata. Its schema leaves the local UUID, reason, coverage, byte counts, publication, and cleanup evidence on the endpoint.

### Admin Logs and Wazuh

Admin Logs supports USB and action filters, resolves stored rule IDs to names, and displays the fixed destination label. The server stores an accepted report and, when Wazuh is configured, inserts its outbox entry in the same transaction. The existing worker forwards the stored log ID, USB action, and server metadata. These paths were checked in source. Receiver ingestion and any alert rules require native lab verification. [Report endpoint](../../server/api/agent_report.php) · [Admin Logs](../../server/admin/logs.php) · [Wazuh configuration](../../server/docs/WAZUH_CONFIGURATION.md)

### Native acceptance checklist

1. Use an authorized personal Windows lab with a standard user, a registered agent and lab server, and disposable NTFS USB media. Confirm both policy GETs, storage-provider access, stable volume and directory IDs, destination write and rename permissions, and local journal permissions.
2. Send synthetic clean and report-only files. Compare source and published bytes and SHA-256. Confirm `ALLOWED` and `LOGGED` on the server and correlate each delivery record with its returned log ID.
3. Verify unlisted media and definitive policy blocks leave the destination unchanged and produce `BLOCKED_TRANSFER`. Confirm whitelist refusals have null policy IDs and empty rule lists. Test incomplete coverage, unavailable policy and identity, and dry runs for the expected local or standard-output diagnostics.
4. Exercise drive-letter changes, a reparse point, a filename collision, cancellation, and a device disconnect. Check source and unrelated files, any staging entries, and the reported publication and cleanup state. An uncertain publication must produce no success row.
5. With policy GETs available, exercise an unavailable report endpoint or a lost acknowledgment. Verify the original transfer outcome, one attempted POST, and `UNACKNOWLEDGED` delivery. Confirm an acknowledged USB row in Admin Logs and, with Wazuh enabled, match its log ID in the outbox and at the receiver. A TCP send timestamp confirms the sender's write. Confirm receipt and any expected alert at Wazuh itself.
6. Record Windows and Python versions, media layout, account privilege level, test commands, structured results, observed filesystem contents, server log IDs, and available receiver evidence.

Native physical-device and server-to-Wazuh acceptance remain open. Per-user journals are local diagnostic evidence and rely on the integrity of that user's profile. A process crash or audit write failure can leave a missing or partial record. Operator reconciliation uses the available filesystem, local receipts, and server evidence. Execution limits, including the 16 MiB source limit, NTFS-only binding, administrative serial identity, and explicit-request scope, still apply.
