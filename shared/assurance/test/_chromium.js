'use strict';
// A headless Chromium for the tests, driven over the DevTools protocol
// through its remote-debugging pipe (fd 3 out, fd 4 in, NUL-delimited
// JSON): no dependency, nothing installed. findChromium() names a binary
// or null, and a test skips, saying so, when there is none (CI has none;
// a developer's machine or the session's container has). withPage(url, fn)
// opens the page, waits for its load event, and gives fn an evaluate()
// that returns a value by value or throws the page's own exception text.
// Underscore-prefixed so node --test does not treat it as a suite.
const fs = require('node:fs');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

// Where scripts/test-browser.sh installs the pinned test browser (since 13 Nov: one browser on every
// machine, scripts/test-browser.json): the same folder it computes. Only a preference: scripts/verify.sh
// checks its fingerprint.
function pinnedBrowser(env = process.env) {
  try {
    const pin = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'scripts', 'test-browser.json'), 'utf8'));
    const base = env.AEIIEA_TEST_BROWSER_DIR || path.join(env.XDG_CACHE_HOME || path.join(env.HOME || require('node:os').homedir(), '.cache'), 'aeiiea-test-browser');
    return path.join(base, pin.version, pin.binary);
  } catch { return null; }
}

function findChromium() {
  // CHROMIUM_PATH names the binary; CHROMIUM_PATH=none says to run as a
  // machine without one would (the skip path, for checking it). Then the
  // pinned browser where it is installed.
  if (process.env.CHROMIUM_PATH === 'none') return null;
  const candidates = [process.env.CHROMIUM_PATH, pinnedBrowser()];
  if (process.env.PLAYWRIGHT_BROWSERS_PATH) candidates.push(path.join(process.env.PLAYWRIGHT_BROWSERS_PATH, 'chromium'));
  candidates.push('/opt/pw-browsers/chromium');
  for (const c of candidates) if (c) { try { fs.accessSync(c, fs.constants.X_OK); return c; } catch { /* next */ } }
  for (const name of ['chromium', 'chromium-browser', 'google-chrome', 'google-chrome-stable', 'chrome']) {
    const r = spawnSync('which', [name], { encoding: 'utf8' });
    if (r.status === 0 && r.stdout.trim()) return r.stdout.trim();
  }
  return null;
}

async function withPage(url, fn, { binary = findChromium(), timeoutMs = 90000 } = {}) {
  if (!binary) throw new Error('no Chromium binary');
  const child = spawn(binary, ['--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--no-first-run', '--no-default-browser-check', '--remote-debugging-pipe', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] });
  const stderr = [];
  child.stderr.on('data', (d) => { stderr.push(d); });
  const out = child.stdio[3]; const inp = child.stdio[4];
  let buf = ''; let nextId = 1; const pending = new Map(); const listeners = [];
  inp.on('data', (d) => {
    buf += d.toString('utf8');
    let i;
    while ((i = buf.indexOf('\0')) >= 0) {
      const text = buf.slice(0, i); buf = buf.slice(i + 1);
      let msg; try { msg = JSON.parse(text); } catch { continue; }
      if (msg.id && pending.has(msg.id)) { const { resolve, reject } = pending.get(msg.id); pending.delete(msg.id); if (msg.error) reject(new Error(`${msg.error.message || 'protocol error'}${msg.error.data ? `: ${msg.error.data}` : ''}`)); else resolve(msg.result); }
      else for (const l of listeners) l(msg);
    }
  });
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => { const id = nextId++; pending.set(id, { resolve, reject }); out.write(JSON.stringify({ id, method, params, sessionId }) + '\0'); });
  const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* gone */ } }, timeoutMs);
  try {
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    await send('Page.enable', {}, sessionId);
    await send('Runtime.enable', {}, sessionId);
    const loaded = new Promise((resolve) => { listeners.push((m) => { if (m.sessionId === sessionId && m.method === 'Page.loadEventFired') resolve(); }); });
    const consoleLines = [];
    listeners.push((m) => { if (m.sessionId === sessionId && m.method === 'Runtime.consoleAPICalled') consoleLines.push(m.params.args.map((a) => a.value !== undefined ? String(a.value) : a.description || a.type).join(' ')); });
    await send('Page.navigate', { url }, sessionId);
    await loaded;
    const evaluate = async (expression) => {
      const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
      if (r.exceptionDetails) {
        const ex = r.exceptionDetails.exception;
        throw new Error(`in the page: ${ex && (ex.description || ex.value) ? (ex.description || ex.value) : r.exceptionDetails.text}`);
      }
      return r.result.value;
    };
    return await fn({ evaluate, consoleLines });
  } finally {
    clearTimeout(timer);
    try { await Promise.race([send('Browser.close'), new Promise((r) => setTimeout(r, 2000))]); } catch { /* closing */ }
    try { child.kill('SIGKILL'); } catch { /* gone */ }
  }
}

module.exports = { findChromium, withPage, pinnedBrowser };
