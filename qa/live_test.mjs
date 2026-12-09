import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = 'D:\\Training-Dask\\phishing_v2';
const SERVER_EXE = path.join(ROOT, 'qa', 'bin', 'server.exe');
const EML_DIR = path.join(ROOT, 'benchmark', 'emails', 'phishing');
const LEGIT_DIR = path.join(ROOT, 'benchmark', 'emails', 'legitimate');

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

async function readSSE(url, headers = {}) {
  const res = await fetch(url, { headers });
  const events = [];
  if (!res.ok) {
    return { status: res.status, body: await res.text(), events };
  }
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
        return { status: res.status, events };
      }
    }
  }
  return { status: res.status, events };
}

async function run() {
  const port = 18081;
  const baseUrl = `http://127.0.0.1:${port}`;
  const proc = spawn(SERVER_EXE, [], {
    cwd: path.join(ROOT, 'qa'), // no .env here -> heuristics-only
    env: {
      ...process.env,
      ADDR: `127.0.0.1:${port}`,
      RATE_PER_MIN: '120',
      RATE_BURST: '100',
      WORKERS: '4',
      OPENROUTER_API_KEY: '',
      GROQ_API_KEY: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  proc.stdout.on('data', d => logs += d.toString());
  proc.stderr.on('data', d => logs += d.toString());

  try {
    await waitForHealth(baseUrl);
    console.log('1. Health:', (await (await fetch(`${baseUrl}/api/health`)).text()));

    // Unknown batch
    const unk = await fetch(`${baseUrl}/api/batches/nonexistent123/events`);
    console.log('2. Unknown batch:', unk.status, await unk.text());

    // Invalid multipart
    const badMp = await fetch(`${baseUrl}/api/batches`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hello: 'world' }),
    });
    console.log('3. Invalid multipart:', badMp.status, await badMp.text());

    // Empty files
    const emptyFd = new FormData();
    emptyFd.append('other', 'val');
    const emptyRes = await fetch(`${baseUrl}/api/batches`, { method: 'POST', body: emptyFd });
    console.log('4. Empty files:', emptyRes.status, await emptyRes.text());

    // 21 files (>20)
    const fd21 = new FormData();
    const sampleBytes = fs.readFileSync(path.join(EML_DIR, '001-paypal-lookalike.eml'));
    for (let i = 0; i < 21; i++) {
      fd21.append('files', new Blob([sampleBytes]), `test-${i}.eml`);
    }
    const res21 = await fetch(`${baseUrl}/api/batches`, { method: 'POST', body: fd21 });
    console.log('5. 21 files (>max):', res21.status, await res21.text());

    // Oversized single upload (> 20*2MB + 1MB? Let's send >2MB single file to check per-file limit, and >41MB for 413)
    const big3mb = fs.readFileSync(path.join(ROOT, 'benchmark', 'emails', 'edge', '03-huge-3mb.eml'));
    const fdBig = new FormData();
    fdBig.append('files', new Blob([big3mb]), '03-huge-3mb.eml');
    const resBig = await fetch(`${baseUrl}/api/batches`, { method: 'POST', body: fdBig });
    const bigJson = await resBig.json();
    const bigSSE = await readSSE(`${baseUrl}${bigJson.eventsUrl}`);
    console.log('6. Oversized single EML (3MB): POST', resBig.status, 'SSE result:', JSON.stringify(bigSSE.events.find(e => e.event === 'file_result')?.data));

    // 1 valid EML
    const fd1 = new FormData();
    fd1.append('files', new Blob([sampleBytes]), '001-paypal-lookalike.eml');
    const res1 = await fetch(`${baseUrl}/api/batches`, { method: 'POST', body: fd1 });
    const j1 = await res1.json();
    const sse1 = await readSSE(`${baseUrl}${j1.eventsUrl}`);
    console.log('7. 1 valid EML: POST', res1.status, 'events:', sse1.events.map(e => `${e.id}:${e.event}`).join(', '));

    // Reconnect with Last-Event-ID=1
    const sseReplay = await readSSE(`${baseUrl}${j1.eventsUrl}`, { 'Last-Event-ID': '1' });
    console.log('8. SSE Last-Event-ID=1 replay:', sseReplay.events.map(e => `${e.id}:${e.event}`).join(', '));

    // 20 valid EMLs
    const fd20 = new FormData();
    const phishFiles = fs.readdirSync(EML_DIR).slice(0, 10);
    const legitFiles = fs.readdirSync(LEGIT_DIR).slice(0, 10);
    for (const f of phishFiles) fd20.append('files', new Blob([fs.readFileSync(path.join(EML_DIR, f))]), f);
    for (const f of legitFiles) fd20.append('files', new Blob([fs.readFileSync(path.join(LEGIT_DIR, f))]), f);
    const t0 = Date.now();
    const res20 = await fetch(`${baseUrl}/api/batches`, { method: 'POST', body: fd20 });
    const j20 = await res20.json();
    const sse20 = await readSSE(`${baseUrl}${j20.eventsUrl}`);
    const totalMs = Date.now() - t0;
    const starts = sse20.events.filter(e => e.event === 'file_started');
    const results = sse20.events.filter(e => e.event === 'file_result');
    const outOfOrder = results.some((r, idx) => r.data.index !== idx);
    const elapsedList = results.map(r => r.data.elapsedMs);
    console.log(`9. 20 valid EMLs: POST=${res20.status}, totalMs=${totalMs}, started=${starts.length}, results=${results.length}, outOfOrder=${outOfOrder}, minElapsedMs=${Math.min(...elapsedList)}, maxElapsedMs=${Math.max(...elapsedList)}, batchDone=${sse20.events.some(e => e.event === 'batch_done')}`);

  } finally {
    proc.kill();
  }

  // Separate rate-limit test with default RATE_PER_MIN=10, RATE_BURST=5
  const port2 = 18082;
  const baseUrl2 = `http://127.0.0.1:${port2}`;
  const proc2 = spawn(SERVER_EXE, [], {
    cwd: path.join(ROOT, 'qa'),
    env: {
      ...process.env,
      ADDR: `127.0.0.1:${port2}`,
      RATE_PER_MIN: '10',
      RATE_BURST: '5',
      OPENROUTER_API_KEY: '',
      GROQ_API_KEY: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    await waitForHealth(baseUrl2);
    const statuses = [];
    for (let i = 0; i < 7; i++) {
      const fd = new FormData();
      fd.append('files', new Blob([fs.readFileSync(path.join(EML_DIR, '001-paypal-lookalike.eml'))]), 'a.eml');
      const r = await fetch(`${baseUrl2}/api/batches`, { method: 'POST', body: fd });
      statuses.push(r.status);
    }
    console.log('10. Rate limit (burst=5, 7 rapid POSTs):', statuses.join(', '));
  } finally {
    proc2.kill();
  }
}

run().catch(e => { console.error(e); process.exit(1); });
