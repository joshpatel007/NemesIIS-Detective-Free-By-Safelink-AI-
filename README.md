# NemesIIS Detective Community

> **NO GUARANTEES. USE AT YOUR OWN RISK.** Provided as is, without warranty to the extent permitted by law. The tool may miss threats or flag benign activity. Preserve original evidence and independently verify findings before taking action.

**[Safelink-AI Community License 1.0](LICENSE)** applies to this distribution. Free for personal study, education and internal defensive use, including inside businesses. This is source-available software. Modification, redistribution, resale, embedding, hosted access and third-party assessment services require separate written permission, subject to the exceptions in the license.

Run `python NemesIIS.py --license` to read the full terms offline.

**Safelink-AI | Python CLI 0.9.1**

Review exported IIS-related inventory and event records offline. The script reads local files and writes JSON. It requires Python 3.8 or later and uses the standard library. No account, installer or API key is required.

## Try the synthetic sample

Run these commands in the folder containing both files. On Windows use PowerShell.

~~~powershell
python NemesIIS.py --self-test
python NemesIIS.py --inventory sample.csv
~~~

On Linux use a terminal.

~~~sh
python3 NemesIIS.py --self-test
python3 NemesIIS.py --inventory sample.csv
~~~

Expect 12 passing synthetic tests. The sample contains three fictional devices and one matching record. The sample command intentionally exits with code 1.

## Use your own exports

~~~sh
python3 NemesIIS.py --help
python3 NemesIIS.py --inventory inventory.csv --events events.csv --output report.json
python3 NemesIIS.py --hash evidence.log
~~~

Use a new report filename for each run. Without --output, the report goes to standard output. Exit code 0 means the analysis returned no findings, 1 means review the findings, and 2 indicates an input or usage error.

The script accepts UTF-8 CSV with a header row. Use sample.csv for the desktop inventory layout. The legacy inventory layout uses DeviceId, DeviceName, CveId, SoftwareName and SoftwareVersion. Event exports use DeviceId, DeviceName, Kind, FileName, Worker, PID, Birth and UTC. Kind is process or load. Use ISO timestamps with an offset. Times without an offset are interpreted as UTC.

The optional --queries command prints legacy Defender templates. It does not execute queries. The inventory template filters one identifier. The offline parser recognizes additional identifiers.

## Limits and data handling

This edition reviews supplied records only. A match requires investigation. An empty report does not establish patch status or rule out compromise. Verify indicator relevance against current vendor guidance. The synthetic tests exercise parser behavior, not live detection coverage.

Keep real evidence and reports outside the repository. Use only synthetic data in issues or examples. Never submit credentials, tenant exports, case data or real host identifiers.

Windows self-tests passed. Native Linux testing is pending.
