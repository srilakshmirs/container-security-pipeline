"""Read-only Flask dashboard backend for Project 35 approval_log.csv."""

import csv
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, jsonify, render_template

# Resolve reports/approval_log.csv relative to the project root (one level above dashboard/)
PROJECT_ROOT = Path(__file__).resolve().parent.parent
CSV_PATH = PROJECT_ROOT / "reports" / "approval_log.csv"

# Indian Standard Time (UTC+05:30) has no daylight saving time, so a fixed offset is exact
IST = timezone(timedelta(hours=5, minutes=30), name="IST")

app = Flask(__name__)


def parse_tag_digest(tag_digest: str) -> tuple[str, str, str]:
    """Split '<commit_tag>@<digest>' into (commit_tag, short_digest, full_digest)."""
    value = (tag_digest or "").strip()
    if "@" not in value:
        return (value or "unknown", "—", "")

    commit_tag, full_digest = value.split("@", 1)
    commit_tag = commit_tag.strip() or "unknown"
    full_digest = full_digest.strip()

    if full_digest.startswith("sha256:"):
        short_digest = f"sha256:{full_digest[7:19]}"
    elif full_digest:
        short_digest = full_digest[:16]
    else:
        short_digest = "—"

    return commit_tag, short_digest, full_digest


def parse_severity_counts(raw_counts: str) -> dict[str, int]:
    """Extract total and fixable counts for CRITICAL and HIGH only (ignores MEDIUM/LOW)."""
    text = raw_counts or ""
    crit_match = re.search(r"CRITICAL=(\d+)\(fixable:(\d+)\)", text)
    high_match = re.search(r"HIGH=(\d+)\(fixable:(\d+)\)", text)

    return {
        "critical_total": int(crit_match.group(1)) if crit_match else 0,
        "critical_fixable": int(crit_match.group(2)) if crit_match else 0,
        "high_total": int(high_match.group(1)) if high_match else 0,
        "high_fixable": int(high_match.group(2)) if high_match else 0,
    }


def format_ist_timestamp(raw_timestamp: str) -> tuple[str, float]:
    """Convert a UTC ISO-8601 timestamp string to an IST display string and sort key."""
    value = (raw_timestamp or "").strip()
    if not value:
        return ("Unknown time", 0.0)

    try:
        # Replace trailing 'Z' with '+00:00' for broad Python compatibility
        dt_utc = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt_utc.tzinfo is None:
            dt_utc = dt_utc.replace(tzinfo=timezone.utc)
        dt_ist = dt_utc.astimezone(IST)
        formatted = dt_ist.strftime("%d %b %Y, %I:%M:%S %p IST")
        return (formatted, dt_utc.timestamp())
    except ValueError:
        return (value, 0.0)


def build_rejection_reason(raw_result: str, crit_fixable: int, high_fixable: int) -> str:
    """Create a human-readable rejection reason when an image fails the policy gate."""
    if raw_result != "REJECTED":
        return ""

    parts = []
    if crit_fixable > 0:
        parts.append(f"{crit_fixable} fixable CRITICAL")
    if high_fixable > 0:
        parts.append(f"{high_fixable} fixable HIGH")

    if not parts:
        return "Rejected: Policy gate check failed"

    total_fixable = crit_fixable + high_fixable
    noun = "vulnerability" if total_fixable == 1 else "vulnerabilities"
    return f"Rejected: {' and '.join(parts)} {noun}"


def read_approval_log() -> dict:
    """Read reports/approval_log.csv and prepare summary + newest-first history."""
    now_ist = datetime.now(IST).strftime("%d %b %Y, %I:%M:%S %p IST")

    if not CSV_PATH.exists() or CSV_PATH.stat().st_size == 0:
        return {
            "empty": True,
            "total": 0,
            "accepted": 0,
            "rejected": 0,
            "latest": None,
            "scans": [],
            "checked_at_ist": now_ist,
        }

    records = []
    with CSV_PATH.open("r", newline="", encoding="utf-8") as csv_file:
        reader = csv.DictReader(csv_file)
        for row_index, row in enumerate(reader):
            # Skip completely empty lines if present in the CSV
            if not any((v or "").strip() for v in row.values()):
                continue

            image = (row.get("image") or "").strip() or "unknown"
            commit_tag, short_digest, full_digest = parse_tag_digest(row.get("tag_digest", ""))
            timestamp_ist, sort_ts = format_ist_timestamp(row.get("timestamp", ""))
            raw_result = (row.get("result") or "").strip().upper()
            status = "Accepted" if raw_result == "APPROVED" else "Rejected"
            counts = parse_severity_counts(row.get("severity_counts", ""))
            reason = build_rejection_reason(
                raw_result,
                counts["critical_fixable"],
                counts["high_fixable"],
            )

            records.append(
                {
                    "image": image,
                    "commit_tag": commit_tag,
                    "short_digest": short_digest,
                    "full_digest": full_digest,
                    "timestamp_ist": timestamp_ist,
                    "timestamp_utc": (row.get("timestamp") or "").strip(),
                    "raw_result": raw_result,
                    "status": status,
                    "critical_total": counts["critical_total"],
                    "critical_fixable": counts["critical_fixable"],
                    "high_total": counts["high_total"],
                    "high_fixable": counts["high_fixable"],
                    "reason": reason,
                    "_sort_ts": sort_ts,
                    "_row_index": row_index,
                }
            )

    # Sort newest first using UTC timestamp and CSV row order as tiebreaker
    records.sort(key=lambda item: (item["_sort_ts"], item["_row_index"]), reverse=True)
    for item in records:
        item.pop("_sort_ts", None)
        item.pop("_row_index", None)

    accepted_count = sum(1 for item in records if item["status"] == "Accepted")
    rejected_count = sum(1 for item in records if item["status"] == "Rejected")

    return {
        "empty": len(records) == 0,
        "total": len(records),
        "accepted": accepted_count,
        "rejected": rejected_count,
        "latest": records[0] if records else None,
        "scans": records,
        "checked_at_ist": now_ist,
    }


@app.route("/")
def index():
    """Serve the dashboard HTML page."""
    return render_template("index.html")


@app.route("/api/scans")
def api_scans():
    """Read approval_log.csv on every request and return scan summary + history as JSON."""
    data = read_approval_log()
    return jsonify(data)


if __name__ == "__main__":
    # Port 8080 avoids conflict with the local registry and demo app on port 5000
    app.run(host="0.0.0.0", port=8080)
