# NemesIIS Detective Community

> **NO GUARANTEES. USE AT YOUR OWN RISK.** Provided as is, without warranty to the extent permitted by law. The tool may miss threats or flag benign activity. Preserve original evidence and independently verify findings before taking action.

**[Safelink-AI Community License 1.0](LICENSE)** applies to this distribution. Free for personal study, education and internal defensive use, including inside businesses. This is source-available software. Modification, redistribution, resale, embedding, hosted access and third-party assessment services require separate written permission, subject to the exceptions in the license.

The packaged CLI provides the full terms through `--license`.

**Safelink-AI | Community CLI 0.9.2**

The current public branch contains documentation and synthetic sample data. The v0.9.2 release provides an unsigned Windows x64 executable with the Python runtime included. A separate Python installation is unnecessary. See [release evidence](release-evidence/README.md) for the VirusTotal process.

## What NemesIIS Community does

NemesIIS Community is a command-line tool for reviewing exported Microsoft IIS and Defender records on your own computer. Give it one or more local files and it produces a JSON report you can read in the terminal or save for later. It runs offline.

| What you provide | What the tool does | What you get |
| --- | --- | --- |
| An inventory CSV with `--inventory` | Compares the vulnerability identifiers in the supplied rows with its tracked list | The number of inventory rows read and the matching device records |
| An events CSV with `--events` | Groups records by IIS worker instance and looks for a child process within ten seconds of a matching load or compiler event | The number of event rows read and any matching process records, with timestamps |
| A local file with `--hash` | Computes SHA-256 from the file bytes | A digest you can compare with a known copy of the same file |

The tool reads files you already have. To review a live server or a Defender tenant, first export the records you want to analyze. Treat a finding as a lead to check against the original records. An empty `findings` list cannot establish that a server is patched or safe.

## First run on Windows

1. Download `NemesIIS-Community.exe`, `sample.csv` and `SHA256SUMS.txt` from the [v0.9.2 release](https://github.com/joshpatel007/NemesIIS-Detective-Free-By-Safelink-AI-/releases/tag/v0.9.2) into the same folder.
2. Compare the output of `Get-FileHash .\NemesIIS-Community.exe` against the executable entry in `SHA256SUMS.txt` before running it.
3. **Open PowerShell in that folder.** If you used the suggested location, run the following commands. Both filenames should appear in the directory listing.

   ~~~powershell
   Set-Location "$env:USERPROFILE\Downloads\NemesIIS"
   Get-ChildItem NemesIIS-Community.exe, sample.csv
   ~~~

4. **Run the built-in checks.** Expect `12 synthetic tests passed`. The Community notice is printed separately to standard error.

   ~~~powershell
   .\NemesIIS-Community.exe --self-test
   ~~~

5. **Analyze the sample and save a report.** Run each line in order so you can see the exit code before opening the report.

   ~~~powershell
   .\NemesIIS-Community.exe --inventory sample.csv --output sample-report.json
   $LASTEXITCODE
   Get-Content sample-report.json
   ~~~

6. **Read the result.** Expect `rows.inventory` to be `3` and one entry in `findings` for `a.example.test`. Exit code `1` means the report contains a finding. To repeat the command, use a new output filename. To print the report directly, leave out `--output sample-report.json`.

Native Linux validation and packaging are pending.

Once the sample works, you can run the same command with your own inventory file. For event correlation or file hashing, follow the examples below.

## Example 1. Review the supplied inventory

~~~powershell
.\NemesIIS-Community.exe --inventory sample.csv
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
.\NemesIIS-Community.exe --events events.csv --output event-report.json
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
.\NemesIIS-Community.exe --hash sample.csv
~~~

Expect exit code 0, empty `findings`, and a `sha256` object mapping `sample.csv` to a lowercase 64-character SHA-256 digest. The digest is computed from the file bytes, including line endings. Repeat `--hash FILE` to include multiple files.

## Use your own exports

You can combine `--inventory`, `--events` and `--hash` in one invocation. Legacy inventory CSV uses `DeviceId,DeviceName,CveId,SoftwareName,SoftwareVersion`. In event CSV, `Kind` is `process` or `load`. Use ISO date and time values with an offset. The parser treats times without an offset as UTC. Use `--queries` to print legacy Defender query templates for a manual export.

| Exit code | Meaning |
| --- | --- |
| 0 | Analysis completed with no findings, or an informational command completed. |
| 1 | The report contains findings to review. |
| 2 | An input or usage error occurred, such as malformed CSV or an existing output filename. |

Omit `--output` to print JSON to standard output. Supply a new filename to save the JSON report. Run `.\NemesIIS-Community.exe --help` for the available flags.

## Limits and data handling

This edition reviews supplied records only. A match requires investigation. An empty report does not establish patch status or rule out compromise. Verify indicator relevance against current vendor guidance. The synthetic tests exercise parser behavior, not live detection coverage.

Keep real evidence and reports outside the repository. Use only synthetic data in issues or examples. Never submit credentials, tenant exports, case data or real host identifiers.

The Community 0.9.2 source self-tests passed on Windows before packaging.
