const result = document.getElementById('result');

function render(report, sourceLabel) {
  result.hidden = false;
  const items = (report.findings || []).map(f => `
    <li>
      <strong>${f.ruleId}</strong> • ${f.severity} • hits: ${f.count} • score: ${f.weightedScore}
      <ul>${(f.snippets || []).map(s => `<li><code>${s.replaceAll('<','&lt;')}</code></li>`).join('')}</ul>
    </li>
  `).join('');

  result.innerHTML = `
    <h2>Report (${sourceLabel})</h2>
    <p><strong>Risk score:</strong> ${report.riskScore}/100 • <strong>Verdict:</strong> ${report.verdict.toUpperCase()}</p>
    ${report.targetUrl ? `<p><strong>URL:</strong> ${report.targetUrl}</p>` : ''}
    <h3>Findings</h3>
    <ol>${items || '<li>No suspicious patterns detected.</li>'}</ol>
    <h3>Hardening checklist</h3>
    <ul>${(report.hardeningChecklist || []).map(x => `<li>${x}</li>`).join('')}</ul>
  `;
}

async function postJson(path, payload) {
  const res = await fetch(path, {
    method: 'POST',
    headers: {'content-type':'application/json'},
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || 'Request failed');
  return data;
}

document.getElementById('urlForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    result.hidden = false;
    result.innerHTML = '<p>Scanning URL…</p>';
    const url = document.getElementById('url').value.trim();
    const data = await postJson('/api/audit-url', { url });
    render(data, 'URL');
  } catch (err) {
    result.innerHTML = `<p class="err">${err.message}</p>`;
  }
});

document.getElementById('textForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    result.hidden = false;
    result.innerHTML = '<p>Scanning text…</p>';
    const text = document.getElementById('text').value;
    const data = await postJson('/api/audit-text', { text });
    render(data, 'text');
  } catch (err) {
    result.innerHTML = `<p class="err">${err.message}</p>`;
  }
});
