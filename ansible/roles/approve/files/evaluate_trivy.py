#!/usr/bin/env python3
"""Evaluate a Trivy JSON report and idempotently append an entry to approval_log.csv."""

import csv
import json
import os
import sys
from datetime import datetime, timezone


def parse_report(report_path: str) -> dict:
    with open(report_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    fixable = {"CRITICAL": 0, "HIGH": 0}

    for res in data.get("Results") or []:
        for vuln in res.get("Vulnerabilities") or []:
            sev = (vuln.get("Severity") or "UNKNOWN").upper()
            counts[sev] = counts.get(sev, 0) + 1
            if sev in fixable and (vuln.get("FixedVersion") or "").strip():
                fixable[sev] += 1

    meta = data.get("Metadata") or {}
    digests = meta.get("RepoDigests") or []
    if digests and "@" in digests[0]:
        digest = digests[0].split("@", 1)[1]
    else:
        digest = data.get("ArtifactID") or "unknown"

    result = "REJECTED" if (fixable["CRITICAL"] + fixable["HIGH"]) > 0 else "APPROVED"
    severity_counts = (
        f"CRITICAL={counts['CRITICAL']}(fixable:{fixable['CRITICAL']});"
        f"HIGH={counts['HIGH']}(fixable:{fixable['HIGH']});"
        f"MEDIUM={counts['MEDIUM']};"
        f"LOW={counts['LOW']}"
    )

    return {
        "result": result,
        "digest": digest,
        "fixable_critical": fixable["CRITICAL"],
        "fixable_high": fixable["HIGH"],
        "severity_counts": severity_counts,
    }


def append_log(log_path: str, image: str, tag_digest: str, timestamp: str, result: str, counts: str) -> bool:
    header = ["image", "tag_digest", "timestamp", "result", "severity_counts"]
    rows = []
    if os.path.exists(log_path) and os.path.getsize(log_path) > 0:
        with open(log_path, "r", newline="", encoding="utf-8") as fh:
            rows = list(csv.reader(fh))

    already_logged = any(
        len(r) >= 5 and r[0] == image and r[1] == tag_digest and r[3] == result and r[4] == counts
        for r in rows[1:]
    )
    if already_logged:
        return False

    os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
    write_header = not rows
    with open(log_path, "a", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        if write_header:
            writer.writerow(header)
        writer.writerow([image, tag_digest, timestamp, result, counts])
    return True


def main() -> int:
    if len(sys.argv) != 5:
        print("Usage: evaluate_trivy.py <report_json> <log_csv> <image_name> <image_tag>", file=sys.stderr)
        return 2

    report_path, log_path, image_name, image_tag = sys.argv[1:5]
    summary = parse_report(report_path)
    tag_digest = f"{image_tag}@{summary['digest']}"
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    log_changed = append_log(log_path, image_name, tag_digest, timestamp, summary["result"], summary["severity_counts"])
    summary["log_changed"] = log_changed
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
