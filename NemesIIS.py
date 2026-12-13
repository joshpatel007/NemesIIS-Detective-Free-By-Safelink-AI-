#!/usr/bin/env python3
"""NemesIIS Detective Community 0.9.1 by Safelink-AI | Python 3.8+
Offline review of UTF-8 Defender exports or desktop inventory CSV.
Use --queries to display the legacy query templates. No tenant access.
Naive timestamps are treated as UTC. Protect reports as sensitive data.
Exit 0 = completed without findings, 1 = review findings, 2 = input error.
Only free functionality is distributed. No account or network required.
"""
import hashlib
import re
from datetime import timezone
import argparse
import csv
import json
import sys
from datetime import datetime
from collections import defaultdict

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


VERSION = "0.9.1"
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
        if not set(fields).issubset(reader.fieldnames or []):
            raise ValueError(f"{path} requires {schema}")
        for row in reader:
            required = ["DeviceId", "DeviceName"] if schema == DESKTOP else fields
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
        if int(r["PID"]) <= 0 or r["Kind"] not in ("load", "process"):
            raise ValueError("Invalid worker PID or event type")
        birth, time = [timestamp(r[k])
                       for k in ("Birth", "UTC")]
        if time < birth:
            raise ValueError("Event predates worker")
        key = (r["DeviceId"], worker, int(r["PID"]), birth)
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


def main():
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
    args = p.parse_args()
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
        data = json.dumps(report, indent=2)
        if args.output:
            import os
            with open(args.output, "x", encoding="utf-8",
                      opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
                stream.write(data + "\n")
        else:
            print(data)
        return 1 if report["findings"] else 0
    except (OSError, ValueError, OverflowError, csv.Error) as exc:
        p.error(str(exc))


if __name__ == "__main__":
    sys.exit(main())
