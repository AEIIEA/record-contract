'use strict';
// Loads the committed checker in a page (the witness, Stage 3 step 4): the
// runtime script by a script element with its integrity attribute, so the
// browser itself refuses a runtime whose bytes differ from the committed
// hash; the module's bytes fetched, hashed on the device with the browser's
// own SHA-256 and compared with the committed hash before anything is
// instantiated; then the module's one function, exactly as load-node.js
// returns it in Node. The bytes loaded are the committed ones, the same
// the equivalence harness measured; nothing here reads a result. Browser
// only: fetch, WebAssembly, crypto.subtle and the document are used here
// and not in the reading (native/reading.js), which is the same in both.
//
//   AeiieaWitnessNative.load({ moduleUrl, runtimeUrl, sha256: { module, runtime } })
//     -> Promise<{ read, bytes, sha256 }>
//
// The page's content policy must allow WebAssembly ('wasm-unsafe-eval')
// and scripts from this origin; a refusal is an error by name, never a
// result.
(function (root) {
  var HEX = /^[0-9a-f]{64}$/;
  function hexToBase64(hex) { var s = ''; for (var i = 0; i < hex.length; i += 2) s += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16)); return root.btoa(s); }
  function sha256Hex(bytes) {
    return root.crypto.subtle.digest('SHA-256', bytes).then(function (d) { return Array.prototype.map.call(new Uint8Array(d), function (b) { return b.toString(16).padStart(2, '0'); }).join(''); });
  }
  // The runtime script once; a second load finds Go already present.
  function loadRuntime(url, sha256) {
    if (typeof root.Go === 'function') return Promise.resolve('present');
    return new Promise(function (resolve, reject) {
      var s = root.document.createElement('script');
      s.src = url;
      s.integrity = 'sha256-' + hexToBase64(sha256);
      s.crossOrigin = 'anonymous';
      s.onload = function () { if (typeof root.Go === 'function') resolve('loaded'); else reject(new Error('the runtime script loaded but offers no Go')); };
      s.onerror = function () { reject(new Error('the runtime script was refused or could not be fetched (its bytes must match the committed hash)')); };
      root.document.head.appendChild(s);
    });
  }
  function load(opts) {
    opts = opts || {};
    var sha = opts.sha256 || {};
    return Promise.resolve().then(function () {
      if (typeof opts.moduleUrl !== 'string' || typeof opts.runtimeUrl !== 'string') throw new Error('the checker\'s addresses were not given');
      if (!HEX.test(sha.module || '') || !HEX.test(sha.runtime || '')) throw new Error('the checker\'s committed hashes were not given');
      if (!root.crypto || !root.crypto.subtle) throw new Error('this page has no crypto.subtle (not a secure context)');
      if (typeof root.WebAssembly !== 'object' || typeof root.WebAssembly.instantiate !== 'function') throw new Error('this browser has no WebAssembly');
      return loadRuntime(opts.runtimeUrl, sha.runtime);
    }).then(function () {
      return root.fetch(opts.moduleUrl, { credentials: 'omit' });
    }).then(function (resp) {
      if (!resp.ok) throw new Error('the checker could not be fetched (' + resp.status + ')');
      return resp.arrayBuffer();
    }).then(function (ab) {
      var bytes = new Uint8Array(ab);
      return sha256Hex(bytes).then(function (actual) {
        if (actual !== sha.module) throw new Error('the checker\'s bytes do not hash to the committed value; not run');
        var go = new root.Go();
        var failed = null;
        return root.WebAssembly.instantiate(bytes, go.importObject).then(function (r) {
          // The program starts and waits forever; its one function appears on the global.
          go.run(r.instance).catch(function (e) { failed = e; });
          var tries = 0;
          function wait() {
            if (typeof root.aeieaNativeRead === 'function') return Promise.resolve();
            if (failed) return Promise.reject(new Error('the checker stopped: ' + (failed && failed.message ? failed.message : String(failed))));
            if (++tries > 2000) return Promise.reject(new Error('the checker did not offer aeieaNativeRead'));
            return new Promise(function (res) { setTimeout(res, 1); }).then(wait);
          }
          return wait().then(function () {
            var read = function (request, response, trustPem, untrustedPem, snapshotDigest, at) { return root.aeieaNativeRead(request, response, trustPem, untrustedPem, snapshotDigest, at); };
            return { read: read, bytes: bytes.length, sha256: actual };
          });
        });
      });
    });
  }
  root.AeiieaWitnessNative = { load: load, sha256Hex: sha256Hex };
})(typeof globalThis !== 'undefined' ? globalThis : this);
