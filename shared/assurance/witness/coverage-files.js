'use strict';
// The record-to-witness walk's inputs, read from files (Node only; the walk itself, coverage.js, takes
// bytes and reads nothing). A file named and not there, or not readable, is given to the walk as not
// given (stop 5b's outside read; the design session, 22 Nov, design branch 20d6db83): the line, the
// record and the inventory are then refused at their own steps, and the day file is not checked,
// manifest_unavailable, since unread is not mismatched. Nothing here decides a step's result.

const fs = require('node:fs');

// coverageInputs({ record, line, inventory, dayFile?, dayFileVersion? }, read?) -> coverage()'s arguments
// read: how a named path becomes bytes (fs.readFileSync by default; a caller resolves its own root).
function coverageInputs(inputs, read = (p) => fs.readFileSync(p)) {
  const i = inputs || {};
  const tryRead = (p) => {
    if (typeof p !== 'string' || !p) return undefined;
    try { return read(p); } catch { return undefined; }
  };
  const out = { record: tryRead(i.record), line: tryRead(i.line), inventory: tryRead(i.inventory) };
  if (typeof i.dayFile !== 'string' || !i.dayFile) return { ...out, unavailable: 'not given' };
  const day = tryRead(i.dayFile);
  if (day === undefined) return { ...out, unavailable: `the day file named, ${i.dayFile}, is not there or cannot be read` };
  return { ...out, manifest: day, manifestVersion: i.dayFileVersion };
}

module.exports = { coverageInputs };
