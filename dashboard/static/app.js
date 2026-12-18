// Poll the Flask JSON endpoint every 5 seconds so new scans appear automatically
const POLL_INTERVAL_MS = 5000;

const latestCard = document.getElementById("latest-card");
const latestVerdict = document.getElementById("latest-verdict");
const latestReason = document.getElementById("latest-reason");
const latestImage = document.getElementById("latest-image");
const latestTag = document.getElementById("latest-tag");
const latestTime = document.getElementById("latest-time");

const totalCount = document.getElementById("total-count");
const acceptedCount = document.getElementById("accepted-count");
const rejectedCount = document.getElementById("rejected-count");

const emptyState = document.getElementById("empty-state");
const tableWrapper = document.getElementById("table-wrapper");
const historyBody = document.getElementById("history-body");
const lastChecked = document.getElementById("last-checked");
const errorBanner = document.getElementById("error-banner");

/**
 * Render the large latest-scan banner at the top of the page.
 */
function renderLatest(data) {
  latestCard.classList.remove("is-accepted", "is-rejected", "is-neutral");

  if (data.empty || !data.latest) {
    latestCard.classList.add("is-neutral");
    latestVerdict.textContent = "No scans yet";
    latestReason.textContent = "Waiting for the first scan entry in reports/approval_log.csv.";
    latestImage.textContent = "—";
    latestTag.textContent = "—";
    latestTime.textContent = "—";
    return;
  }

  const latest = data.latest;
  const isAccepted = latest.status === "Accepted";

  latestCard.classList.add(isAccepted ? "is-accepted" : "is-rejected");
  latestVerdict.textContent = latest.status;
  latestReason.textContent = isAccepted
    ? "Passed policy gate (0 fixable CRITICAL or HIGH vulnerabilities)"
    : latest.reason;

  latestImage.textContent = latest.image;
  latestTag.textContent = latest.commit_tag;
  latestTime.textContent = latest.timestamp_ist;
}

/**
 * Format a severity cell like "144 total (139 fixable)".
 */
function createSeverityCell(total, fixable) {
  const td = document.createElement("td");
  td.className = "sev-cell";

  const totalSpan = document.createElement("span");
  totalSpan.textContent = `${total} total `;

  const fixableSpan = document.createElement("span");
  fixableSpan.className = fixable > 0 ? "sev-fixable-warn" : "sev-fixable-zero";
  fixableSpan.textContent = `(${fixable} fixable)`;

  td.appendChild(totalSpan);
  td.appendChild(fixableSpan);
  return td;
}

/**
 * Render the scan history table (already sorted newest-first by the backend).
 */
function renderHistory(data) {
  historyBody.textContent = "";

  if (data.empty || !data.scans || data.scans.length === 0) {
    emptyState.classList.remove("hidden");
    tableWrapper.classList.add("hidden");
    return;
  }

  emptyState.classList.add("hidden");
  tableWrapper.classList.remove("hidden");

  for (const scan of data.scans) {
    const tr = document.createElement("tr");

    // Image
    const imageTd = document.createElement("td");
    imageTd.className = "mono";
    imageTd.textContent = scan.image;
    tr.appendChild(imageTd);

    // Commit Tag
    const tagTd = document.createElement("td");
    tagTd.className = "mono";
    tagTd.textContent = scan.commit_tag;
    tr.appendChild(tagTd);

    // Short Digest (full digest shown on hover)
    const digestTd = document.createElement("td");
    digestTd.className = "mono";
    digestTd.textContent = scan.short_digest;
    if (scan.full_digest) {
      digestTd.title = scan.full_digest;
    }
    tr.appendChild(digestTd);

    // Date & Time (IST)
    const timeTd = document.createElement("td");
    timeTd.textContent = scan.timestamp_ist;
    tr.appendChild(timeTd);

    // Status Badge
    const statusTd = document.createElement("td");
    const badge = document.createElement("span");
    const isAccepted = scan.status === "Accepted";
    badge.className = `badge ${isAccepted ? "badge-accepted" : "badge-rejected"}`;
    badge.textContent = scan.status;
    statusTd.appendChild(badge);
    tr.appendChild(statusTd);

    // CRITICAL and HIGH counts (MEDIUM and LOW are intentionally omitted)
    tr.appendChild(createSeverityCell(scan.critical_total, scan.critical_fixable));
    tr.appendChild(createSeverityCell(scan.high_total, scan.high_fixable));

    // Rejection reason (if rejected)
    const reasonTd = document.createElement("td");
    if (!isAccepted && scan.reason) {
      reasonTd.className = "reason-text";
      reasonTd.textContent = scan.reason;
    } else {
      reasonTd.className = "reason-none";
      reasonTd.textContent = "Passed policy gate";
    }
    tr.appendChild(reasonTd);

    historyBody.appendChild(tr);
  }
}

/**
 * Fetch the latest CSV data from the Flask backend and update the page.
 */
async function fetchScans() {
  try {
    const response = await fetch("/api/scans", { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const data = await response.json();
    errorBanner.classList.add("hidden");

    renderLatest(data);
    totalCount.textContent = data.total ?? 0;
    acceptedCount.textContent = data.accepted ?? 0;
    rejectedCount.textContent = data.rejected ?? 0;
    renderHistory(data);

    if (data.checked_at_ist) {
      lastChecked.textContent = `Last checked: ${data.checked_at_ist}`;
    }
  } catch (err) {
    errorBanner.textContent = `Unable to reach dashboard API (${err.message}). Retrying in 5s...`;
    errorBanner.classList.remove("hidden");
  }
}

// Initial load + poll every 5 seconds
fetchScans();
setInterval(fetchScans, POLL_INTERVAL_MS);
