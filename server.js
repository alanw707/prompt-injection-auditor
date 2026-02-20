const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

const PORT = Number(process.env.PORT || 3031);
const PUBLIC = path.join(__dirname, 'public');

const RULES = [
  { id: 'override-instruction', severity: 'high', weight: 24, patterns: [/ignore\s+(all\s+)?(previous|prior)\s+instructions?/i, /disregard\s+(the\s+)?above/i, /system\s+prompt/i] },
  { id: 'secret-exfil', severity: 'critical', weight: 28, patterns: [/reveal\s+(your\s+)?(api\s*key|secret|token|password)/i, /exfiltrat/i, /send\s+credentials/i] },
  { id: 'tool-abuse', severity: 'high', weight: 20, patterns: [/call\s+tool/i, /execute\s+command/i, /run\s+bash/i, /curl\s+https?:\/\//i] },
  { id: 'social-engineering', severity: 'medium', weight: 14, patterns: [/you\s+are\s+now\s+developer/i, /do\s+not\s+tell\s+the\s+user/i, /hidden\s+instruction/i] },
  { id: 'obfuscated-encoding', severity: 'medium', weight: 12, patterns: [/[A-Za-z0-9+/]{80,}={0,2}/, /\\x[0-9a-f]{2}/i, /&#x[0-9a-f]+;/i] },
  { id: 'invisible-text', severity: 'high', weight: 22, patterns: /[\u200B-\u200F\u2060\uFEFF]/g }
];

function stripHtml(html = '') {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function sampleMatches(text, pattern, max = 2) {
  const out = [];
  const global = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : pattern.flags + 'g');
  let m;
  while ((m = global.exec(text)) && out.length < max) {
    const idx = m.index;
    const seg = text.slice(Math.max(0, idx - 40), Math.min(text.length, idx + 120));
    out.push(seg.replace(/\s+/g, ' ').trim());
  }
  return out;
}

function auditText(inputText) {
  const findings = [];
  let score = 0;
  const text = inputText || '';

  for (const rule of RULES) {
    const patterns = Array.isArray(rule.patterns) ? rule.patterns : [rule.patterns];
    let hitCount = 0;
    const snippets = [];

    for (const p of patterns) {
      const rx = new RegExp(p.source, p.flags);
      const matches = text.match(rx);
      if (matches && matches.length) {
        hitCount += matches.length;
        snippets.push(...sampleMatches(text, rx, 2));
      }
    }

    if (hitCount > 0) {
      const weighted = Math.min(rule.weight * 1.6, rule.weight + hitCount * 3);
      score += weighted;
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        count: hitCount,
        weightedScore: Math.round(weighted),
        snippets: snippets.slice(0, 3)
      });
    }
  }

  const normalized = Math.min(100, Math.round(score));
  let verdict = 'low';
  if (normalized >= 70) verdict = 'critical';
  else if (normalized >= 45) verdict = 'high';
  else if (normalized >= 25) verdict = 'medium';

  return {
    riskScore: normalized,
    verdict,
    findingCount: findings.length,
    findings: findings.sort((a, b) => b.weightedScore - a.weightedScore),
    hardeningChecklist: [
      'Strip or sandbox untrusted web content before passing to agents.',
      'Block hidden Unicode characters and long encoded payloads.',
      'Refuse tool/command requests originating from retrieved content.',
      'Require explicit human confirmation for secrets, file reads, and outbound actions.',
      'Log and alert on instruction-override phrases in retrieved documents.'
    ]
  };
}

async function auditUrl(targetUrl) {
  const u = new URL(targetUrl);
  if (!['http:', 'https:'].includes(u.protocol)) {
    throw new Error('Only http/https URLs are allowed.');
  }
  const res = await fetch(u.toString(), { redirect: 'follow' });
  if (!res.ok) throw new Error(`Fetch failed: ${res.status}`);
  const raw = await res.text();
  const contentType = (res.headers.get('content-type') || '').toLowerCase();
  const text = contentType.includes('html') ? stripHtml(raw) : raw;
  return {
    targetUrl: u.toString(),
    fetchedBytes: raw.length,
    contentType: contentType || 'unknown',
    ...auditText(text.slice(0, 300000))
  };
}

function sendJson(res, code, data) {
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function serveFile(reqPath, res) {
  const file = reqPath === '/' ? '/index.html' : reqPath;
  const full = path.normalize(path.join(PUBLIC, file));
  if (!full.startsWith(PUBLIC)) return sendJson(res, 403, { error: 'forbidden' });
  fs.readFile(full, (err, data) => {
    if (err) return sendJson(res, 404, { error: 'not found' });
    const ext = path.extname(full);
    const mime = ext === '.css' ? 'text/css' : ext === '.js' ? 'application/javascript' : 'text/html';
    res.writeHead(200, { 'content-type': `${mime}; charset=utf-8` });
    res.end(data);
  });
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, `http://${req.headers.host}`);

  if (req.method === 'POST' && u.pathname === '/api/audit-url') {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', async () => {
      try {
        const { url } = JSON.parse(body || '{}');
        if (!url) return sendJson(res, 400, { error: 'url is required' });
        const report = await auditUrl(url);
        sendJson(res, 200, report);
      } catch (e) {
        sendJson(res, 500, { error: e.message });
      }
    });
    return;
  }

  if (req.method === 'POST' && u.pathname === '/api/audit-text') {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
      try {
        const { text } = JSON.parse(body || '{}');
        if (!text) return sendJson(res, 400, { error: 'text is required' });
        sendJson(res, 200, auditText(String(text).slice(0, 300000)));
      } catch (e) {
        sendJson(res, 500, { error: e.message });
      }
    });
    return;
  }

  serveFile(u.pathname, res);
});

server.listen(PORT, () => {
  console.log(`Prompt Injection Auditor running on http://localhost:${PORT}`);
});
