# NemesIIS Detective Community

> **NO GUARANTEES. USE AT YOUR OWN RISK.** Provided as is, without warranty to the extent permitted by law. The tool may miss threats or flag benign activity. Preserve original evidence and independently verify findings before taking action.

**[Safelink-AI Community License 1.0](LICENSE)** applies to this distribution. Free for personal study, education and internal defensive use, including inside businesses. This is source-available software. Modification, redistribution, resale, embedding, hosted access and third-party assessment services require separate written permission, subject to the exceptions in the license.

Run `python NemesIIS.py --license` to read the full terms offline.

**Safelink-AI | Python CLI 0.9.2**

Review exported IIS-related inventory and event records offline. The script reads local files and writes JSON. It requires Python 3.8 or later and uses the standard library. No account, installer or API key is required.

## Check the CLI

Run the commands from the folder containing `NemesIIS.py` and `sample.csv`. On Linux, use `python3` in place of `python`.

~~~powershell
python NemesIIS.py --self-test
~~~

Expected output is `12 synthetic tests passed` and exit code 0. The Community notice is printed separately to standard error.

## Example 1. Review the supplied inventory

~~~powershell
python NemesIIS.py --inventory sample.csv
$LASTEXITCODE
~~~

The input is a UTF-8 CSV with the columns `DeviceName,IP,WebEvidence,CveId,LastSeen,DeviceId`. The CLI reads three inventory rows and compares the identifiers in each `CveId` field with those it tracks. A field may contain multiple identifiers separated by `|`.

The JSON written to standard output includes these fields.

~~~json
{
  "rows": {"inventory": 3, "events": 0},
  "findings": [
    {
      "signal": "Inventory record",
      "DeviceName": "a.example.test",
      "IP": "192.0.2.1",
      "WebEvidence": "w3wp.exe",
      "CveId": "CVE-2026-142748",
      "LastSeen": "synthetic",
      "DeviceId": "1"
    }
  ],
  "inputs": ["inventory"]
}
~~~

PowerShell prints exit code 1 because the report contains a finding. The full report also lists the edition, version, tracked identifiers and interpretation guidance.

## Example 2. Correlate a worker's events and save JSON

Save the following synthetic data as `events.csv` in UTF-8.

~~~csv
DeviceId,DeviceName,Kind,FileName,Worker,PID,Birth,UTC
1,a.example.test,load,App_Web_demo.dll,w3wp.exe,456,2026-12-10T12:00:00Z,2026-12-10T12:01:00Z
1,a.example.test,process,whoami.exe,w3wp.exe,456,2026-12-10T12:00:00Z,2026-12-10T12:01:06Z
~~~

~~~powershell
python NemesIIS.py --events events.csv --output event-report.json
$LASTEXITCODE
Get-Content event-report.json
~~~

The parser groups records by device, worker name, PID and worker birth time. The process record follows the matching load by six seconds, inside the ten-second window. Expect exit code 1 and a new `event-report.json` with `rows.events` equal to 2. The finding includes these fields.

~~~json
{
  "signal": "Review IIS child process",
  "DeviceName": "a.example.test",
  "worker": "w3wp.exe",
  "pid": 456,
  "anchor": "app_web_demo.dll",
  "child": "whoami.exe",
  "childUTC": "2026-12-10 12:01:06+00:00"
}
~~~

## Example 3. Hash a file

~~~powershell
python NemesIIS.py --hash sample.csv
~~~

Expect exit code 0, empty `findings`, and a `sha256` object mapping `sample.csv` to a lowercase 64-character SHA-256 digest. The digest is computed from the file bytes, including line endings. Repeat `--hash FILE` to include multiple files.

## Use your own exports

You can combine `--inventory`, `--events` and `--hash` in one invocation. Legacy inventory CSV uses `DeviceId,DeviceName,CveId,SoftwareName,SoftwareVersion`. In event CSV, `Kind` is `process` or `load`. Use ISO date and time values with an offset. The parser treats times without an offset as UTC. Use `--queries` to print legacy Defender query templates for a manual export.

| Exit code | Meaning |
| --- | --- |
| 0 | Analysis completed with no findings, or an informational command completed. |
| 1 | The report contains findings to review. |
| 2 | An input or usage error occurred, such as malformed CSV or an existing output filename. |

Omit `--output` to print JSON to standard output. Supply a new filename to save the JSON report. Run `python NemesIIS.py --help` for the available flags.

## Limits and data handling

This edition reviews supplied records only. A match requires investigation. An empty report does not establish patch status or rule out compromise. Verify indicator relevance against current vendor guidance. The synthetic tests exercise parser behavior, not live detection coverage.

Keep real evidence and reports outside the repository. Use only synthetic data in issues or examples. Never submit credentials, tenant exports, case data or real host identifiers.

Windows self-tests passed. Native Linux testing is pending.
