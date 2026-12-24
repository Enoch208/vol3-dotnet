"""Compares linux.dotnet.Assemblies JSON output with the truth each demo process printed.

usage: validate.py <serial log> <assemblies.json>
"""

import json
import sys
from collections import Counter


def read_truth(path):
    processes = {}
    current = None
    text = open(path, errors="replace").read().split("TRUTH-BEGIN")[1].split("TRUTH-END")[0]
    for line in text.replace("\r", "").splitlines():
        parts = line.split("|")
        if parts[0] == "PROC":
            current = {
                "mode": parts[2],
                "version": parts[3],
                "sha256": parts[4],
                "files": Counter(),
                "dynamic": 0,
                "memory": 0,
            }
            processes[int(parts[1])] = current
        elif parts[0] == "ASM":
            if parts[2] == "dynamic":
                current["dynamic"] += 1
            elif parts[2] and not parts[2].endswith("Dropped.dll"):
                current["files"][parts[2]] += 1
            else:
                current["memory"] += 1
    return processes


def main(serial, output):
    rows = json.load(open(output))
    failures = 0
    print(
        f"{'PID':>4} {'runtime':9} {'scenario':12} {'files':>9} {'missed':>6} {'extra':>5} {'no file':>9} {'hash':>5}"
    )
    for pid, truth in read_truth(serial).items():
        mine = [row for row in rows if row["PID"] == pid]
        found = {row["Path"] for row in mine if row["Kind"] == "File"}
        without_file = [row for row in mine if row["Kind"] not in ("File", "Dynamic")]
        expected = set(truth["files"])
        missed, extra = expected - found, found - expected
        hashes = [row["SHA256"] for row in without_file]
        hash_ok = truth["sha256"] in hashes if truth["memory"] else not hashes
        ok = not missed and len(without_file) == truth["memory"] and hash_ok
        failures += not ok
        print(
            f"{pid:>4} {truth['version']:9} {truth['mode']:12} {len(expected & found):>4}/{len(expected):<4} {len(missed):>6} {len(extra):>5}"
            f" {len(without_file):>4}/{truth['memory']:<4} {'ok' if hash_ok else 'BAD':>5}  {'PASS' if ok else 'FAIL'}"
        )
        for label, names in (("missed", missed), ("extra", extra)):
            if names:
                print(f"       {label}: {', '.join(sorted(name.split('/')[-1] for name in names)[:8])}")
    return failures


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
