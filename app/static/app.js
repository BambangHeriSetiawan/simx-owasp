const form = document.querySelector("#scan");
const button = form.querySelector("button");
const status = document.querySelector("#status");
const results = document.querySelector("#results");
const findings = document.querySelector("#findings");
const ratings = {"🔴": "Red", "🟡": "Amber", "🟢": "Green"};

function showResult(data) {
  document.querySelector("#summary").textContent =
    `${data.domain} · ${ratings[data.overall_rating]} · ${data.score}/100`;
  const base = `/api/scan/${encodeURIComponent(data.domain)}/report`;
  document.querySelector("#markdown").href = `${base}.md`;
  document.querySelector("#json").href = `${base}.json`;
  findings.replaceChildren();
  for (const check of data.checks) {
    for (const finding of check.findings) {
      const row = findings.insertRow();
      row.insertCell().textContent = finding.title;
      row.insertCell().textContent = finding.status;
      const badge = document.createElement("span");
      badge.className = `badge ${finding.severity}`;
      badge.textContent = finding.severity;
      row.insertCell().append(badge);
      const evidence = row.insertCell();
      evidence.textContent = finding.evidence;
      if (finding.recommendation) {
        const action = document.createElement("small");
        action.textContent = finding.recommendation;
        evidence.append(action);
      }
      const frameworks = row.insertCell();
      for (const code of [...finding.owasp, ...finding.iso]) {
        const tag = document.createElement("span");
        tag.className = "tag";
        tag.textContent = code;
        frameworks.append(tag);
      }
    }
  }
  results.hidden = false;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  button.disabled = true;
  status.textContent = "Checking public records and responses…";
  results.hidden = true;
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({domain: form.elements.domain.value}),
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(typeof data.detail === "string" ? data.detail : "Check the domain and try again.");
    }
    showResult(data);
    status.textContent = "Check complete.";
  } catch (error) {
    status.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
