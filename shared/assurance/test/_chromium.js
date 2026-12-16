'use strict';
// A headless Chromium for the tests, driven over the DevTools protocol
// through its remote-debugging pipe (fd 3 out, fd 4 in, NUL-delimited
// JSON): no dependency, nothing installed. findChromium() names a binary
// or null, and a test skips, saying so, when there is none (CI has none;
// a developer's machine or the session's container has). withPage(url, fn)
// opens the page, waits for its load event, and gives fn an evaluate()
// that returns a value by value or throws the page's own exception text.
// Underscore-prefixed so node --test does not treat it as a suite.
//
// Two accidents it guards against (Codex's cold read of Release 2's candidate, 16 Dec; the design
// session): a dead or busy browser hanging the first command a stranger runs (sh check.sh stalled in
// the witness browser test, at 446 s and 105 s), and a test writing into the reader's own browser
// profile (with their browser open, its profile is locked and the pipe resets). So withPage() starts
// Chromium on a profile folder of its own, made new in the system's temporary folder and removed
// after; and when Chromium exits, can't be started, or gives no answer within timeoutMs, every
// request still waiting, and the wait for the page's load, is refused with the reason and the last
// lines Chromium wrote, so the test fails saying why instead of waiting for ever
// (test/chromium-helper.test.js plays each with a stand-in).
const fs = require('node:fs');
const os = require('node:os');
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

// The last lines a process wrote, for a failure's message: up to five, each cut at 300 characters.
function lastLines(chunks, n = 5) {
  const lines = Buffer.concat(chunks).toString('utf8').split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(-n);
  return lines.length ? lines.map((l) => (l.length > 300 ? `${l.slice(0, 300)}…` : l)).join(' | ') : '(none)';
}

// A wait that doesn't keep the process alive on its own.
const pause = (ms) => new Promise((resolve) => { setTimeout(resolve, ms).unref(); });

// Every profile still on disk, removed as the process ends, however it ends short of a kill (as
// explorer/scripts/rendered/browser.js does for the rendered checks).
const profiles = new Set();
process.on('exit', () => { for (const dir of profiles) { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* gone */ } } });

async function withPage(url, fn, { binary = findChromium(), timeoutMs = 90000 } = {}) {
  if (!binary) throw new Error('no Chromium binary');
  // A profile of its own, never the reader's: made here, removed in the finally below.
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'aeiiea-test-chromium-'));
  const stderr = [];
  let buf = ''; let nextId = 1; const pending = new Map(); const listeners = [];
  // Once Chromium is gone or late: the reason. Every request waiting is refused with it, and so is
  // every one sent after, and the wait for the page's load (gone).
  let failure = null; let refuse = null;
  const gone = new Promise((_, reject) => { refuse = reject; });
  gone.catch(() => { /* awaited only beside the load wait */ });
  const fail = (why) => {
    if (failure) return;
    failure = new Error(`${why}; the last lines Chromium wrote: ${lastLines(stderr)}`);
    for (const { reject } of pending.values()) reject(failure);
    pending.clear();
    refuse(failure);
  };
  profiles.add(profile);
  let child = null; let out = null; let timer = null; let exited = Promise.resolve();
  // In a process group of its own, where there are groups, so stopping it stops every process of it:
  // a helper left running wrote into the profile after it was removed.
  const group = process.platform !== 'win32';
  const stop = () => { try { if (group) process.kill(-child.pid, 'SIGKILL'); else child.kill('SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch { /* gone */ } } };
  const send = (method, params = {}, sessionId) => (failure ? Promise.reject(failure) : new Promise((resolve, reject) => { const id = nextId++; pending.set(id, { resolve, reject }); out.write(JSON.stringify({ id, method, params, sessionId }) + '\0'); }));
  try {
    child = spawn(binary, ['--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--no-first-run', '--no-default-browser-check', `--user-data-dir=${profile}`, '--remote-debugging-pipe', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'], detached: group });
    exited = new Promise((resolve) => { child.once('exit', resolve); child.once('error', resolve); });
    child.on('error', (e) => fail(`Chromium could not be started (${e.code || e.message})`));
    child.on('exit', (code, signal) => {
      const why = `Chromium exited (${signal ? `signal ${signal}` : `code ${code}`}) before the test was done`;
      // Its last lines may still be on their way: wait for its stderr to end, a quarter of a second at most.
      if (!child.stderr || child.stderr.readableEnded) fail(why);
      else { child.stderr.once('end', () => fail(why)); pause(250).then(() => fail(why)); }
    });
    if (child.stderr) { child.stderr.on('data', (d) => { stderr.push(d); }); child.stderr.on('error', () => { /* the exit says why */ }); }
    out = child.stdio[3]; const inp = child.stdio[4];
    // A write to a browser that has gone ends in an error on the pipe; the exit above says why.
    out.on('error', () => {}); inp.on('error', () => {});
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
    timer = setTimeout(() => { fail(`no answer from Chromium within ${timeoutMs} ms`); stop(); }, timeoutMs);
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    await send('Page.enable', {}, sessionId);
    await send('Runtime.enable', {}, sessionId);
    const loaded = new Promise((resolve) => { listeners.push((m) => { if (m.sessionId === sessionId && m.method === 'Page.loadEventFired') resolve(); }); });
    const consoleLines = [];
    listeners.push((m) => { if (m.sessionId === sessionId && m.method === 'Runtime.consoleAPICalled') consoleLines.push(m.params.args.map((a) => a.value !== undefined ? String(a.value) : a.description || a.type).join(' ')); });
    await send('Page.navigate', { url }, sessionId);
    await Promise.race([loaded, gone]);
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
    if (child) {
      if (!failure) { try { await Promise.race([send('Browser.close'), pause(2000)]); } catch { /* closing */ } }
      stop();
      // The profile is removed once Chromium has stopped writing to it (two seconds at most).
      await Promise.race([exited, pause(2000)]);
      // This end of its pipes closed, so a process it left behind holding them can't keep the test alive.
      for (const s of [child.stdio[3], child.stdio[4], child.stderr]) { try { if (s) s.destroy(); } catch { /* closed */ } }
    }
    // Removed now, and again every 200 ms for up to 5 s should anything of it still be writing there;
    // kept for the sweep at the process's end until gone.
    const remove = () => { try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 3, retryDelay: 20 }); } catch { /* still in use */ } };
    remove();
    const until = Date.now() + 5000;
    const again = () => { remove(); if (!fs.existsSync(profile) && Date.now() > until - 4000) { profiles.delete(profile); return; } if (Date.now() < until) pause(200).then(again); };
    pause(200).then(again);
  }
}

module.exports = { findChromium, withPage, pinnedBrowser };
