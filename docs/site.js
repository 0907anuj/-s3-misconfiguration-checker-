const sampleFindings = [
  { id: "S3-BPA-ACCOUNT-ALL-ENABLED", title: "Account Block Public Access is fully enabled", detail: "All four account-level protections are on.", status: "PASS", severity: "INFO", evidence: "Synthetic fixture: all four BPA flags are true." },
  { id: "S3-BPA-BUCKET-ALL-ENABLED", title: "Bucket Block Public Access needs review", detail: "One bucket-level setting is unset.", status: "REVIEW", severity: "MEDIUM", evidence: "Synthetic fixture: BlockPublicPolicy is false. Account-level protection may still affect effective access." },
  { id: "S3-POLICY-PUBLIC", title: "Policy classified as public by AWS signal", detail: "Review policy intent and protection context.", status: "REVIEW", severity: "HIGH", evidence: "Synthetic fixture: PolicyStatus.IsPublic = true. This is not proof of internet reachability." },
  { id: "S3-ACL-PUBLIC", title: "No global-group ACL grant found", detail: "No AllUsers or AuthenticatedUsers grant in this example.", status: "PASS", severity: "INFO", evidence: "Synthetic fixture: public_grants = []." },
  { id: "S3-ACCESS-LOGGING", title: "Server access logging could not be checked", detail: "Permission is missing in this example.", status: "UNKNOWN", severity: "MEDIUM", evidence: "Synthetic fixture: AccessDenied. Unknown does not mean safe." },
  { id: "S3-OWNERSHIP-ACL-ENABLED", title: "ACL check is not applicable", detail: "Bucket owner enforced disables ACL access control.", status: "NOT_APPLICABLE", severity: "INFO", evidence: "Synthetic fixture: ObjectOwnership = BucketOwnerEnforced." }
];

const statusClass = (status) => status === "NOT_APPLICABLE" ? "na" : status.toLowerCase().replaceAll("_", "-");
const statusCounts = sampleFindings.reduce((counts, finding) => {
  counts[finding.status] = (counts[finding.status] || 0) + 1;
  return counts;
}, {});

function renderMetrics() {
  const root = document.querySelector("#demo-metrics");
  const metrics = [
    ["EXAMPLE BUCKETS", "02", "invented names"],
    ["NEEDS REVIEW", String(statusCounts.REVIEW || 0).padStart(2, "0"), "human judgment"],
    ["PASS", String(statusCounts.PASS || 0).padStart(2, "0"), "narrow checks only"],
    ["UNKNOWN", String(statusCounts.UNKNOWN || 0).padStart(2, "0"), "incomplete evidence"]
  ];
  root.innerHTML = metrics.map(([label, value, note], index) => `<div class="metric-box ${index === 1 ? "review-metric" : index === 2 ? "pass-metric" : index === 3 ? "unknown-metric" : ""}"><span>${label}</span><strong>${value}</strong><small>${note}</small></div>`).join("");
  document.querySelector("#demo-total").textContent = String(sampleFindings.length).padStart(2, "0");
  document.querySelector("#filter-all").textContent = sampleFindings.length;
  for (const status of ["REVIEW", "PASS", "UNKNOWN"]) {
    const target = document.querySelector(`#filter-${status.toLowerCase()}`);
    target.textContent = statusCounts[status] || 0;
  }
}

function renderBars() {
  const labels = [["REVIEW", "REVIEW", "review-fill"], ["PASS", "PASS", "pass-fill"], ["UNKNOWN", "UNKNOWN", "unknown-fill"], ["N/A", "NOT_APPLICABLE", "na-fill"]];
  document.querySelector("#demo-bars").innerHTML = labels.map(([label, status, style]) => {
    const count = statusCounts[status] || 0;
    return `<div class="bar-item"><b>${count}</b><div class="bar-fill ${style} count-${count}"></div><small>${label}</small></div>`;
  }).join("");
}

let activeFilter = "ALL";
function renderFindings() {
  const search = document.querySelector("#finding-search").value.trim().toLowerCase();
  const filtered = sampleFindings.filter((finding) => {
    const matchesStatus = activeFilter === "ALL" || finding.status === activeFilter;
    const matchesSearch = `${finding.id} ${finding.title} ${finding.detail} ${finding.status}`.toLowerCase().includes(search);
    return matchesStatus && matchesSearch;
  });
  document.querySelector("#finding-list").innerHTML = filtered.map((finding, index) => `<article class="finding-row" data-index="${sampleFindings.indexOf(finding)}"><strong class="finding-name">${finding.title}</strong><span class="finding-detail">${finding.id}</span><span class="status-pill ${statusClass(finding.status)}-pill">${finding.status.replaceAll("_", " ")}</span><span class="severity">${finding.severity}</span><button class="expand-btn" type="button" aria-expanded="false" aria-label="Show evidence for ${finding.id}">＋</button><p class="finding-evidence">${finding.evidence}</p></article>`).join("");
  document.querySelector("#no-results").hidden = filtered.length > 0;
}

document.querySelectorAll(".filter").forEach((button) => button.addEventListener("click", () => {
  document.querySelectorAll(".filter").forEach((item) => item.classList.remove("active"));
  button.classList.add("active");
  activeFilter = button.dataset.filter;
  renderFindings();
}));
document.querySelector("#finding-search").addEventListener("input", renderFindings);
document.querySelector("#finding-list").addEventListener("click", (event) => {
  const button = event.target.closest(".expand-btn");
  if (!button) return;
  const row = button.closest(".finding-row");
  const expanded = row.classList.toggle("expanded");
  button.setAttribute("aria-expanded", String(expanded));
  button.textContent = expanded ? "−" : "＋";
});
document.querySelector("#copy-command").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  try {
    await navigator.clipboard.writeText(document.querySelector("#scan-command").textContent);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Select to copy";
  }
  window.setTimeout(() => { button.textContent = "Copy command"; }, 1800);
});

renderMetrics();
renderBars();
renderFindings();

const backendUrl = "http://127.0.0.1:8765";
const backendCheck = document.querySelector("#check-backend");
const liveScanButton = document.querySelector("#run-live-scan");
const liveStatus = document.querySelector("#live-status");
const liveToken = document.querySelector("#local-token");
const expectedAccount = document.querySelector("#expected-account");
const liveReport = document.querySelector("#live-report");
let localReport = null;

if (backendCheck && liveScanButton) {
  backendCheck.addEventListener("click", async () => {
    liveScanButton.disabled = true;
    liveStatus.textContent = "Checking the local scanner…";
    try {
      const response = await fetch(`${backendUrl}/health`, { method: "GET", cache: "no-store" });
      if (!response.ok) throw new Error("The local scanner did not respond.");
      liveStatus.textContent = "Local scanner is reachable. Enter its access token and the expected account ID.";
      liveScanButton.disabled = false;
    } catch {
      liveStatus.textContent = "Could not reach the local scanner. Start it on this computer and confirm its allowed website origin.";
    }
  });

  liveScanButton.addEventListener("click", async () => {
    const account = expectedAccount.value.trim();
    if (!/^\d{12}$/.test(account)) {
      liveStatus.textContent = "Enter the expected 12-digit AWS account ID.";
      expectedAccount.focus();
      return;
    }
    if (!liveToken.value) {
      liveStatus.textContent = "Paste the local access token printed in the backend terminal.";
      liveToken.focus();
      return;
    }
    liveScanButton.disabled = true;
    backendCheck.disabled = true;
    liveStatus.textContent = "Scanning selected S3 configuration. This may take a while for accounts with many buckets…";
    liveReport.hidden = true;
    try {
      const response = await fetch(`${backendUrl}/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-SEDA-Token": liveToken.value },
        body: JSON.stringify({ expected_account: account }),
        cache: "no-store"
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.detail || "Scan failed.");
      localReport = payload;
      const reviewCount = payload.coverage?.status_counts?.REVIEW ?? 0;
      document.querySelector("#live-summary").textContent = `${payload.bucket_count} bucket(s) · ${reviewCount} check(s) to review · account ${payload.account_id}`;
      document.querySelector("#live-report-json").textContent = JSON.stringify(payload, null, 2);
      liveReport.hidden = false;
      liveStatus.textContent = "Scan complete. The report is displayed only in this browser session; download it only if you can store it securely.";
    } catch (error) {
      liveStatus.textContent = error instanceof TypeError
        ? "Could not reach the local scanner. Check that it is running and that this website's exact origin is allowed."
        : error.message;
    } finally {
      liveScanButton.disabled = false;
      backendCheck.disabled = false;
    }
  });

  document.querySelector("#download-report").addEventListener("click", () => {
    if (!localReport) return;
    const blob = new Blob([JSON.stringify(localReport, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `seda-private-scan-${localReport.scan_id}.json`;
    link.click();
    URL.revokeObjectURL(url);
  });
}
