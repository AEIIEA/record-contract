'use strict';
// The test browser's driver (./_chromium.js) fails with a reason and never hangs (Codex's cold read
// of Release 2's candidate, 16 Dec; the design session). sh check.sh stalled in the witness browser
// test, at 446 s and 105 s, when the browser died or never answered; and the browser ran on the
// reader's own profile, locked while their browser was open. Stand-ins for Chromium, small shell
// scripts, play the accidents: one exits at once, one never answers, one writes down how it was
// started. No browser is needed, so this runs on any machine with a POSIX shell. Each test has
// node --test's own time limit, so a driver that hangs fails here instead of waiting for ever.
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { withPage } = require('./_chromium');

let dir;
const leftBehind = []; // files naming a process a stand-in leaves holding its pipes, stopped after the tests
const standIn = (name, body) => {
  const file = path.join(dir, name);
  fs.writeFileSync(file, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  return file;
};
const notReached = async () => { throw new Error('the page was never meant to open'); };
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code !== 'ESRCH'; } };

describe('the test browser\'s driver: a dead or silent browser ends in a reason, never a hang', { skip: process.platform === 'win32' ? 'its stand-ins need a POSIX shell' : false }, () => {
  before(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aeiiea-chromium-stand-in-')); });
  after(() => {
    for (const file of leftBehind) { try { process.kill(Number(fs.readFileSync(file, 'utf8')), 'SIGKILL'); } catch { /* gone, or never started */ } }
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('a browser that exits at once: refused at once, with the last lines it wrote, well before its time limit', { timeout: 15000 }, async () => {
    const binary = standIn('exits.sh', 'echo "stand-in: the profile is locked, exiting" >&2\nexit 3');
    const started = Date.now();
    await assert.rejects(withPage('about:blank', notReached, { binary, timeoutMs: 5000 }), (e) => {
      assert.match(e.message, /^Chromium exited \(code 3\) before the test was done; the last lines Chromium wrote: stand-in: the profile is locked, exiting$/);
      return true;
    });
    const took = Date.now() - started;
    assert.ok(took < 2500, `refused after ${took} ms; its time limit was 5000 ms`);
  });

  it('a browser that never answers: refused when its time limit passes, and stopped', { timeout: 15000 }, async () => {
    // As a busy browser's helper processes can, a child of the stand-in holds its pipes open, so
    // stopping the stand-in alone neither resets them nor ends them: the wait that never settled.
    const pidFile = path.join(dir, 'silent.pid'); const heldFile = path.join(dir, 'silent-child.pid');
    const binary = standIn('silent.sh', `echo $$ > '${pidFile}'\nsleep 30 &\necho $! > '${heldFile}'\necho "stand-in: started, answering nothing" >&2\nexec sleep 30`);
    leftBehind.push(heldFile);
    const started = Date.now();
    await assert.rejects(withPage('about:blank', notReached, { binary, timeoutMs: 500 }), (e) => {
      assert.match(e.message, /^no answer from Chromium within 500 ms; the last lines Chromium wrote: stand-in: started, answering nothing$/);
      return true;
    });
    const took = Date.now() - started;
    assert.ok(took >= 500 && took < 3000, `refused after ${took} ms; its time limit was 500 ms`);
    const pid = Number(fs.readFileSync(pidFile, 'utf8'));
    assert.ok(Number.isInteger(pid) && pid > 0);
    assert.equal(alive(pid), false, 'the stand-in is stopped, not left running');
  });

  it('a profile of its own: one new folder in the temporary folder, never the reader\'s, removed after', { timeout: 15000 }, async () => {
    const argsFile = path.join(dir, 'args.txt');
    const binary = standIn('records.sh', `for a in "$@"; do echo "$a"; done > '${argsFile}'\nexit 0`);
    await assert.rejects(withPage('about:blank', notReached, { binary, timeoutMs: 5000 }), (e) => {
      assert.match(e.message, /^Chromium exited \(code 0\) before the test was done; the last lines Chromium wrote: \(none\)$/);
      return true;
    });
    const given = fs.readFileSync(argsFile, 'utf8').split('\n').filter((a) => a.startsWith('--user-data-dir'));
    assert.equal(given.length, 1, `one --user-data-dir: ${JSON.stringify(given)}`);
    const profile = given[0].slice('--user-data-dir='.length);
    assert.equal(path.dirname(profile), os.tmpdir());
    assert.match(path.basename(profile), /^aeiiea-test-chromium-/);
    assert.equal(fs.existsSync(profile), false, 'the profile folder is removed after');
  });
});
