'use strict';
// Dates and times as the contract reads them (the spec's G11 and G28, the core sitting, step 2): a
// real calendar day and time, one that survives a round trip through a date, never what an engine's
// own parser makes of a string (Date.parse takes "Sat, 10 Oct 2026 17:20:00 GMT", and rolls
// 2026-02-30 over to 2 March). No clock, no locale; the same in Node and in a page.

// Whether these are a real day and time of the proleptic Gregorian calendar, in UTC.
function realDayAndTime(y, mo, d, h, mi, s) {
  const t = new Date(0);
  t.setUTCFullYear(y, mo - 1, d);
  t.setUTCHours(h, mi, s, 0);
  return t.getUTCFullYear() === y && t.getUTCMonth() === mo - 1 && t.getUTCDate() === d
    && t.getUTCHours() === h && t.getUTCMinutes() === mi && t.getUTCSeconds() === s;
}

// The ECMAScript date-time string format with its time and a UTC offset
// (YYYY-MM-DDTHH:mm, :ss and .sss optional, then Z or ±HH:mm), naming a real day and time: what a
// bundle's generatedAt must be (G11).
const DATE_TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{3})?)?(?:Z|[+-](\d{2}):(\d{2}))$/;
function isDateTime(s) {
  const m = typeof s === 'string' ? DATE_TIME.exec(s) : null;
  if (!m) return false;
  const [, y, mo, d, h, mi, sec = '00', oh = '00', om = '00'] = m;
  return Number(oh) <= 23 && Number(om) <= 59 && realDayAndTime(Number(y), Number(mo), Number(d), Number(h), Number(mi), Number(sec));
}

// The day an index line's timestamp names, its first ten characters, when the whole timestamp has
// the line schema's form (YYYY-MM-DDTHH:mm:ss, an optional fraction, then Z, and nothing else) and
// names a real day and time; null otherwise (G28: 2026-02-30T25:61:61Z matched the shape and named a
// day file that no day has). Anchored at both ends from 0.7.0 (stop 5b's outside read, the design
// session, 22 Nov, design branch 20d6db83): before, a timestamp real for its first nineteen
// characters named that day whatever followed, where two independent checkers read the text as the
// whole form, as the line schema does.
const STAMP = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?Z$/;
function dayOfStamp(timestamp) {
  const m = typeof timestamp === 'string' ? STAMP.exec(timestamp) : null;
  if (!m) return null;
  const [, y, mo, d, h, mi, s] = m.map(Number);
  return realDayAndTime(y, mo, d, h, mi, s) ? timestamp.slice(0, 10) : null;
}

module.exports = { isDateTime, dayOfStamp, realDayAndTime };
