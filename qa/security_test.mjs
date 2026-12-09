import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = 'D:\\Training-Dask\\phishing_v2';
const SERVER_EXE = path.join(ROOT, 'qa', 'bin', 'server.exe');
const EDGE_DIR = path.join(ROOT, 'benchmark', 'emails', 'edge');
const PHISH_DIR = path.join(ROOT, 'benchmark', 'emails', 'phishing');

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

async function waitForHealth(baseUrl) {
  for (let i = 0; i < 30; i++) {
    try {
      const res = await fetch(`${baseUrl}/api/health`);
      if (res.ok) return true;
    } catch {}
    await sleep(200);
  }
  throw new Error('Server failed to become healthy');
}

async function readSSE(url) {
  const res = await fetch(url);
  const events = [];
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let idx;
    while ((idx = buf.indexOf('\n\n')) !== -1) {
      const frame = buf.slice(0, idx);
      buf = buf.slice(idx + 2);
      const ev = { id: null, event: null, data: null };
      for (const line of frame.split('\n')) {
        if (line.startsWith('id: ')) ev.id = line.slice(4);
        else if (line.startsWith('event: ')) ev.event = line.slice(7);
        else if (line.startsWith('data: ')) ev.data = JSON.parse(line.slice(6));
      }
      if (ev.event) events.push(ev);
      if (ev.event === 'batch_done') {
        await reader.cancel();
        return { status: res.status, headers: Object.fromEntries(res.headers.entries()), events };
      }
    }
  }
  return { status: res.status, headers: Object.fromEntries(res.headers.entries()), events };
}

async function run() {
  const port = 18083;
  const baseUrl = `http://127.0.0.1:${port}`;
  const proc = spawn(SERVER_EXE, [], {
    cwd: path.join(ROOT, 'qa'),
    env: {
      ...process.env,
      ADDR: `127.0.0.1:${port}`,
      RATE_PER_MIN: '120',
      RATE_BURST: '100',
      WORKERS: '4',
      MAX_BATCHES: '4',
      OPENROUTER_API_KEY: '',
      GROQ_API_KEY: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await waitForHealth(baseUrl);

    // 1. Upload all 13 edge files
    const edgeFiles = fs.readdirSync(EDGE_DIR).sort();
    const fdEdge = new FormData();
    for (const f of edgeFiles) {
      fdEdge.append('files', new Blob([fs.readFileSync(path.join(EDGE_DIR, f))]), f);
    }
    const rEdge = await fetch(`${baseUrl}/api/batches`, { method: 'POST', body: fdEdge });
    const jEdge = await rEdge.json();
    const sseEdge = await readSSE(`${baseUrl}${jEdge.eventsUrl}`);
    console.log('Security Headers:', JSON.stringify({
      'x-content-type-options': sseEdge.headers['x-content-type-options'],
      'content-security-policy': sseEdge.headers['content-security-policy'],
      'cache-control': sseEdge.headers['cache-control'],
    }));
    console.log('--- 13 Edge Files Results ---');
    for (const ev of sseEdge.events.filter(e => e.event === 'file_result').sort((a, b) => a.data.index - b.data.index)) {
      const d = ev.data;
      console.log(`${d.filename}: status=${d.status}, error=${d.error || ''}, label=${d.verdict?.label || ''}, score=${d.verdict?.score ?? ''}`);
    }

    // 2. Path traversal + control char filename in multipart
    const sample = fs.readFileSync(path.join(PHISH_DIR, '001-paypal-lookalike.eml'));
    const fdTrav = new FormData();
    fdTrav.append('files', new Blob([sample]), '../../etc/passwd\x00.eml');
    const rTrav = await fetch(`${baseUrl}/api/batches`, { method: 'POST', body: fdTrav });
    const jTrav = await rTrav.json();
    console.log('Path traversal POST:', rTrav.status, JSON.stringify(jTrav));
    if (jTrav.eventsUrl) {
      const sseTrav = await readSSE(`${baseUrl}${jTrav.eventsUrl}`);
      const travRes = sseTrav.events.find(e => e.event === 'file_result')?.data;
      console.log('Path traversal filename sanitized to:', JSON.stringify(travRes?.filename));
    }

    // 3. Concurrent uploads (6 simultaneous > MAX_BATCHES=4)
    const conc = await Promise.all(Array.from({ length: 6 }, async () => {
      const fd = new FormData();
      fd.append('files', new Blob([sample]), 'c.eml');
      const r = await fetch(`${baseUrl}/api/batches`, { method: 'POST', body: fd });
      return r.status;
    }));
    console.log('6 concurrent POSTs (MAX_BATCHES=4):', conc.join(', '));

    // 4. Oversized total upload (>41MB) -> 413
    const bigBuf = Buffer.alloc(42 * 1024 * 1024, 0x41);
    const fd413 = new FormData();
    fd413.append('files', new Blob([bigBuf]), 'huge.eml');
    const r413 = await fetch(`${baseUrl}/api/batches`, { method: 'POST', body: fd413 });
    console.log('Oversized total upload (42MB):', r413.status, await r413.text());

  } finally {
    proc.kill();
  }
}

run().catch(e => { console.error(e); process.exit(1); });
