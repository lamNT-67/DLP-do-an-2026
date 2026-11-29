# Managed USB copy dry run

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

## Proposed Increment 2B

After lab acceptance, add execution for a single explicit managed copy. Bind inspection to the exact source bytes used for the copy, revalidate the physical destination and policy at the write boundary, and define collision and interrupted-copy behavior. Report the actual transfer result after observing the operation.
