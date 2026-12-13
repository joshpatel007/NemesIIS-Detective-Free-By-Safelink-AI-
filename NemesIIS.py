#!/usr/bin/env python3
"""NemesIIS Detective Community 0.9.2 by Safelink-AI | Python 3.8+
NO GUARANTEES. USE AT YOUR OWN RISK. See --license for full terms.
Offline review of UTF-8 Defender exports or desktop inventory CSV.
Use --queries to display the legacy query templates. No tenant access.
Naive timestamps are treated as UTC. Protect reports as sensitive data.
Exit 0 = completed without findings, 1 = review findings, 2 = input error.
Only free functionality is distributed. No account or network required.
"""
import argparse
import csv
import hashlib
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone

CVE = "CVE-2026-142748"
QUERIES = """
// 1. inventory.csv
DeviceTvmSoftwareVulnerabilities
| where CveId =~ "CVE-2026-142748"
| distinct DeviceId, DeviceName, CveId, SoftwareName, SoftwareVersion

// 2. events.csv
union (DeviceProcessEvents | where ActionType == "ProcessCreated" | extend Kind="process"),
      (DeviceImageLoadEvents | where FileName startswith "App_Web_" and FileName endswith ".dll" | extend Kind="load")
| where Timestamp >= ago(7d)
| where InitiatingProcessFileName in~ ("w3wp.exe","iisexpress.exe")
| project DeviceId, DeviceName, Kind, FileName, Worker=InitiatingProcessFileName,
          PID=InitiatingProcessId, Birth=tostring(InitiatingProcessCreationTime),
          UTC=tostring(Timestamp)
"""
INV = "DeviceId DeviceName CveId SoftwareName SoftwareVersion"
EV = "DeviceId DeviceName Kind FileName Worker PID Birth UTC"
IGNORE = set("csc.exe cvtres.exe conhost.exe werfault.exe wermgr.exe".split())


VERSION = "0.9.2"
TRACKED = (CVE, "CVE-2026-145705", "CVE-2026-105519")
DESKTOP = "DeviceName IP WebEvidence CveId LastSeen DeviceId"


def timestamp(value):
    # Defender exports may contain seven fractional digits.
    value = re.sub(r"([.,])(\d+)", lambda m: "." + (m[2]+"000000")[:6], value)
    if not re.match(r"^\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d", value):
        raise ValueError("Expected ISO date and time")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1048576), b""):
            h.update(block)
    return h.hexdigest()


def rows(path, schema):
    if not path:
        return
    with open(path, encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        headers = reader.fieldnames or []
        if len(headers) != len(set(headers)):
            raise ValueError("Duplicate CSV column")
        if schema == INV and set(DESKTOP.split()).issubset(headers):
            schema = DESKTOP
        fields = schema.split()
        if not set(fields).issubset(headers):
            raise ValueError(f"{path} requires {schema}")
        required = ["DeviceId", "DeviceName"] if schema == DESKTOP else fields
        for row in reader:
            if None in row or None in row.values() or any(not row[k].strip() for k in required):
                raise ValueError(f"{path} incomplete row {reader.line_num}")
            yield {k: row[k].strip() for k in fields}


def analyze(inventory, events):
    matches = []
    counts = dict(inventory=0, events=0)
    groups = defaultdict(set)
    for r in inventory:
        counts["inventory"] += 1
        ids = {item.strip().upper() for item in r["CveId"].split("|")}
        for item in TRACKED:
            if item in ids:
                record = dict(r, CveId=item)
                label = "Inventory record" if "WebEvidence" in r else "Defender vulnerability record"
                matches.append(dict(signal=label, **record))
    for r in events:
        counts["events"] += 1
        worker = r["Worker"].lower()
        if worker not in ("w3wp.exe", "iisexpress.exe"):
            continue
        pid = int(r["PID"])
        if pid <= 0 or r["Kind"] not in ("load", "process"):
            raise ValueError("Invalid worker PID or event type")
        birth, time = [timestamp(r[k])
                       for k in ("Birth", "UTC")]
        if time < birth:
            raise ValueError("Event predates worker")
        key = (r["DeviceId"], worker, pid, birth)
        groups[key].add((time, r["Kind"], r["FileName"].lower(), r["DeviceName"]))
    for (device, worker, pid, birth), records in groups.items():
        anchor = None
        for time, kind, name, host in sorted(records, key=lambda x: (x[0], x[1] == "process" and x[2] != "vbc.exe", x)):
            if kind == "load":
                if name.startswith("app_web_") and name.endswith(".dll"):
                    anchor = time, name
            elif name == "vbc.exe":
                anchor = time, name
            elif anchor and name not in IGNORE and (time-anchor[0]).total_seconds() <= 10:
                matches.append(dict(signal="Review IIS child process", DeviceId=device,
                                    DeviceName=host, worker=worker, pid=pid, birth=str(birth),
                                    anchor=anchor[1], anchorUTC=str(anchor[0]),
                                    child=name, childUTC=str(time)))
    return dict(edition="Community", version=VERSION, cve=CVE, tracked=TRACKED, rows=counts, findings=matches,
                caution="Verify patch status independently. Correlate behavior with IIS and EDR logs. No matches cannot establish safety.")


def test():
    base = dict(zip(EV.split(), "A srv process vbc.exe w3wp.exe 12 2026-12-10T00:00:00 2026-12-10T00:01:00".split()))
    child = dict(base, FileName="CMD.EXE", UTC="2026-12-10T00:01:10")
    dll = dict(base, Kind="load", FileName="App_Web_test.dll")
    cases = [([child, base], 1), ([dll, child], 1), ([child], 0),
             ([base, dict(child, UTC="2026-12-10T00:01:11")], 0),
             ([base, dict(child, DeviceId="B")], 0),
             ([base, dict(child, Birth="2026-12-10T00:00:01")], 0),
             ([base, dict(child, PID="13")], 0),
             ([base, dict(child, FileName="csc.exe")], 0)]
    for events, expected in cases:
        if len(analyze([], events)["findings"]) != expected:
            raise RuntimeError(events)
    if len(analyze([dict(CveId=CVE), dict(CveId="other")], [])["findings"]) != 1:
        raise RuntimeError("Inventory test failed")
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "sample.csv"
        path.write_text(",".join(DESKTOP.split())+"\nsrv,,, "+CVE+"|"+TRACKED[1]+",,1\nhost,,,,,2\n", encoding="utf-8-sig")
        report = analyze(rows(path, INV), [])
        if len(report["findings"]) != 2 or report["rows"]["inventory"] != 2:
            raise RuntimeError("Desktop CSV test failed")
        path.write_bytes(b"abc")
        if digest(path) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad":
            raise RuntimeError("Hash test failed")
        if timestamp("2026-01-01T01:00:00.1234567+01:00") != timestamp("2026-01-01T00:00:00.123456Z"):
            raise RuntimeError("UTC conversion failed")
    print("12 synthetic tests passed")


# Embed the terms so that a single-file download remains self-contained.
LICENSE_TEXT = """Safelink-AI Community License 1.0
NemesIIS Detective Community

Copyright 2026 the respective copyright holders. All rights reserved
except as expressly granted below. Safelink-AI is the project publisher.
This is a proprietary, source-available license.

1. Scope and permission

This license applies to the Community software, documentation and examples
distributed with this notice. Each rights holder grants you a worldwide,
nonexclusive, royalty-free, nontransferable license to download, inspect,
make necessary internal copies of and run the unmodified Community edition
for personal study, education and your own internal defensive operations.
Businesses may use it internally without charge. Employees may run it on
behalf of their organization within this scope. Only analyze systems and
data you are authorized to assess. Keep this license and all notices intact.

2. Reserved rights

Without separate written permission from the applicable rights holders,
you may not modify the software, distribute copies, sublicense, sell, rent,
rebrand, embed it in another product, make it available as a hosted service,
or use it to provide assessments or managed services to third parties.
No trademark license or right to claim endorsement is granted.
This license does not restrict rights that cannot be waived under applicable
law or rights independently granted by GitHub's terms to view and fork
public repositories on GitHub. Third-party materials retain their own terms.
You retain your rights in your input data. You may use and share generated
reports, subject to confidentiality, privacy and other applicable obligations.
That permission does not authorize providing the services restricted above.

3. No guarantees. Use at your own risk.

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, THE SOFTWARE AND
DOCUMENTATION ARE PROVIDED "AS IS" AND "AS AVAILABLE", WITHOUT WARRANTIES
OR GUARANTEES OF ANY KIND, EXPRESS, IMPLIED OR STATUTORY, INCLUDING
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, TITLE, NON-INFRINGEMENT,
ACCURACY, COMPLETENESS, SECURITY AND UNINTERRUPTED OPERATION.

Results may contain false positives and false negatives. No result proves
a system is safe, patched, uncompromised or compliant. Independently verify
findings before acting. Preserve originals, use working copies and maintain
backups. No support, fixes or updates are promised.

4. Limitation of liability

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, THE COPYRIGHT HOLDERS,
CONTRIBUTORS AND PUBLISHER SHALL NOT BE LIABLE FOR DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, CONSEQUENTIAL OR EXEMPLARY DAMAGES ARISING FROM USE
OF OR INABILITY TO USE THE MATERIALS, INCLUDING DATA LOSS, MISSED DETECTIONS,
BUSINESS INTERRUPTION AND LOST PROFITS, UNDER ANY THEORY OF LIABILITY,
EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGES. NOTHING IN THESE TERMS
EXCLUDES OR LIMITS LIABILITY THAT CANNOT LAWFULLY BE EXCLUDED OR LIMITED.

5. Termination

Permission under this license ends if you breach its terms. Stop using the
materials and remove copies held under this grant, except where retention
is required by law. The rights reservations, warranty disclaimer and
liability limitations survive termination.
"""
NOTICE = ("NO GUARANTEES. USE AT YOUR OWN RISK. Provided as is. "
          "Verify findings independently. Safelink-AI Community License 1.0 (--license).")


def argument_parser():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version="NemesIIS Detective Community "+VERSION)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--queries", action="store_true", help="Display legacy Defender templates only")
    mode.add_argument("--self-test", action="store_true", help="Run offline regression tests")
    p.add_argument("--events", help="Defender CSV with " + EV)
    p.add_argument("--inventory", help="CSV with " + INV + " or " + DESKTOP)
    p.add_argument("--hash", action="append", metavar="FILE", help="Compute SHA-256 (repeatable)")
    p.add_argument("--output", help="Create a new JSON report without overwriting an existing file")
    p.add_argument("--license", action="store_true", help="Print the full Community license and exit")
    return p


def write_report(report, output):
    data = json.dumps(report, indent=2)
    if not output:
        print(data)
        return
    with open(output, "x", encoding="utf-8",
              opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
        stream.write(data + "\n")


def main():
    print(NOTICE, file=sys.stderr)
    p = argument_parser()
    args = p.parse_args()
    if args.license:
        print(LICENSE_TEXT, end="")
        return 0
    inputs = [k for k in ("inventory", "events", "hash") if getattr(args, k)]
    if args.queries or args.self_test:
        if inputs or args.output:
            p.error("Run --queries or --self-test separately")
        if args.queries:
            print(QUERIES)
        else:
            test()
        return 0
    if not inputs:
        if args.output:
            p.error("Provide an input file")
        p.print_help()
        return 0
    try:
        report = analyze(rows(args.inventory, INV), rows(args.events, EV))
        report["inputs"] = inputs
        if args.hash:
            report["sha256"] = {path: digest(path) for path in args.hash}
        write_report(report, args.output)
        return 1 if report["findings"] else 0
    except (OSError, ValueError, OverflowError, csv.Error) as exc:
        p.error(str(exc))


if __name__ == "__main__":
    sys.exit(main())
