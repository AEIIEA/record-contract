'use strict';
// U2 (the redesign's fix list, 2026-10-16): versioned schemas, pinned by
// profile. Every schema ever published is kept in schemas/published/, named
// by the SHA-256 of its exact bytes; each profile version names the
// fingerprints it applies; the verifier holds a bundle's carried copies to
// exactly those, the profile selected from the record's own artifactType.
// Before it, the verifier held every bundle to its one pair of schemas, so
// registering a second type (which changes the envelope's list of types)
// would have failed every bundle already made; the design session found
// that, and a scratch copy confirmed it on all six fixture bundles.
//
// Here: the store's own rules; every fixture bundle with its old verdict;
// then a second type, rem_session, registered in a scratch copy of the
// verifier the way a new harness would be (a published envelope listing
// it, a profile naming that envelope, a registry entry), under which every
// fixture gives the very result it gives today, a rem_session record
// verifies under its own profile, and a bundle carrying a published schema
// other than the one its profile names fails, in both directions; and the
// scratch copy's browser build follows the same rule. The scratch copy
// lives in a temporary folder; nothing in the repository is written.
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const F = require('./_fixture');
const store = require('../schemas/store');
const { PROFILE_REGISTRY, selectProfile } = require('../profiles/registry');
const { KINDS, schemasFor } = require('../kinds');
const { verifyBundle, verifyFiles, readTree } = require('../verify');
const { parseMap } = require('../resolve');
const { sha256Prefixed, sha256Hex, buildChecksums, CHECKSUMS_FILE } = require('../lib/hash');

const LAYER = path.resolve(__dirname, '..');                 // shared/assurance
const STORE_DIR = path.join(LAYER, 'schemas', 'published');
const ENVELOPE = 'envelope.schema.json';
const INDEX_LINE = 'index-line.schema.json';
const FIRST_PAIR = Object.freeze({
  [ENVELOPE]: 'sha256:bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b',
  [INDEX_LINE]: 'sha256:bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41',
});
const SCHEMA_PASS = 'the envelope schema accepts the record and the index-line schema accepts the line; the carried schemas are the verifier\'s own';
const EXCERPT = fs.readFileSync(F.EXCERPT_FILE);
const plain = (x) => JSON.parse(JSON.stringify(x));
const byId = (r, id) => r.checks.find((c) => c.id === id);
const failing = (r) => r.checks.filter((c) => c.status === 'fail').map((c) => c.id);

// Every fixture bundle, with the verdict it has had since it was made.
const FIXTURES = [
  ['assurance/fixtures/proving-ground/bundle', 'pass'],
  ['assurance/fixtures/proving-ground/bundle-v0.2', 'pass'],
  ['assurance/fixtures/historical/bundle-v0.2', { '2026-07-15': 'partial', '2026-10-05': 'partial', '2026-10-10': 'pass', '2026-10-11': 'pass' }],
].flatMap(([dir, verdict]) => fs.readdirSync(path.join(F.ROOT, dir)).filter((n) => n.startsWith('aeiiea-bundle-')).map((n) => {
  const day = /_(\d{4}-\d{2}-\d{2})T/.exec(n)[1];
  return { dir: path.join(F.ROOT, dir, n), rel: `${dir}/${n}`, verdict: typeof verdict === 'string' ? verdict : verdict[day] };
}));

// A bundle's files with some replaced and the checksums regenerated, so
// only the change itself can fail.
function withFiles(files, changes) {
  const out = new Map(files);
  for (const [p, bytes] of Object.entries(changes)) out.set(p, bytes);
  out.delete(CHECKSUMS_FILE);
  out.set(CHECKSUMS_FILE, buildChecksums(out));
  return out;
}

describe('the published schema store', () => {
  it('every file in schemas/published/ is named by the SHA-256 of its exact bytes, and the folder holds exactly the store\'s list', () => {
    const files = fs.readdirSync(STORE_DIR).sort();
    for (const f of files) {
      assert.match(f, /^[0-9a-f]{64}\.json$/);
      assert.equal(sha256Hex(fs.readFileSync(path.join(STORE_DIR, f))), f.slice(0, 64), f);
    }
    assert.deepEqual(files, Object.keys(store.PUBLISHED).map((fp) => path.posix.basename(store.storeFile(fp))).sort());
  });
  it('each published schema is the one its entry says: its role and its own title', () => {
    for (const [fp, entry] of Object.entries(store.PUBLISHED)) {
      assert.ok(store.ROLES.includes(entry.role), fp);
      assert.match(entry.published, /^\d{4}-\d{2}-\d{2}$/, fp);
      assert.equal(JSON.parse(store.readPublished(fp).toString('utf8')).title, entry.title, fp);
    }
  });
  it('keeps the pair published with the first bundle, byte for byte, forever: the store is append only', () => {
    for (const [role, fp] of Object.entries(FIRST_PAIR)) {
      assert.equal(store.PUBLISHED[fp].role, role);
      assert.equal(sha256Prefixed(store.readPublished(fp)), fp);
    }
    assert.deepEqual({ ...store.CORE_PINS }, { ...FIRST_PAIR }, 'the core applies the first pair when no profile is registered');
  });
  it('every schema version every kind lists names, for each role, a published schema of that role, and nothing else; no profile names schemas (stop 3)', () => {
    for (const k of KINDS) {
      for (const [version, pair] of Object.entries(k.schemaVersions)) {
        assert.deepEqual(Object.keys(pair).sort(), [...store.ROLES].sort(), `${k.type} ${version}`);
        for (const role of store.ROLES) {
          assert.ok(store.isPublished(pair[role]), `${k.type} ${version} ${role}`);
          assert.equal(store.PUBLISHED[pair[role]].role, role, `${k.type} ${version} ${role}`);
        }
      }
    }
    for (const [type, entry] of Object.entries(PROFILE_REGISTRY)) for (const [version, profile] of Object.entries(entry.versions)) assert.equal(profile.schemas, undefined, `${type} ${version}: the checks come from the profile, the shape from the record's own version in its kind's list`);
    assert.deepEqual({ ...schemasFor('symposium_session', '1.3.0') }, { ...FIRST_PAIR }, 'a symposium record of 1.3.0 is read by the pair every symposium bundle carries');
  });
  it('refuses a fingerprint it has not published, by name, and finds none through an inherited property', () => {
    for (const fp of ['sha256:' + '0'.repeat(64), 'constructor', '__proto__', 'bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b', undefined, null]) {
      assert.equal(store.isPublished(fp), false, String(fp));
      assert.throws(() => store.readPublished(fp), /is not a published schema/, String(fp));
    }
  });
});

// The schema-evolution gate (the outside reader's Finding 1, 2026-10-16; since stop 3 the verifier
// selects schemas by the record's own sealed schemaVersion, from its kind's list). An existing
// version's pins never change; a new version adds its own; nothing is removed. Every version a kind
// has ever published is here, with its pins; a new one adds its line here too (mcp/HARNESS_ONBOARDING.md,
// step 1), so changing or dropping a pinned version fails this test, never a record of that version.
const pinsOf = (envelope, line) => Object.freeze({ [ENVELOPE]: `sha256:${envelope}`, [INDEX_LINE]: `sha256:${line}` });
const PINS_EVER = Object.freeze({
  // 1.4.0 (stop 5a, unit 3, G4): its own envelope, the line published with the first pair.
  symposium_session: Object.freeze({ '1.3.0': FIRST_PAIR, '1.4.0': pinsOf('adc721c04d21b2833b0bbf6b3d3674cac15603af5e368ad78e0f4eeb17dbff43', 'bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41') }),
  // The three kinds registered not live at stop 4 (unit 4), each its own pair at 0.1.0.
  source_capture: Object.freeze({ '0.1.0': pinsOf('80aa1deee9b81ff160ade98bfee18ba9d50dc6b6652f00b571732122ff958dec', 'e933fed8d1f64c24a3d38fc806227a0d040efec0a876e160e235b3ad5e621d86') }),
  reading: Object.freeze({ '0.1.0': pinsOf('96e6ac72f434308c64553055914161ba774d2d1ce09a2345ba5d987fc6ee49a2', '2a00ddfdda009d650d342cdfa15e47d2c434d973aed795bb05326d0a8171dc44') }),
  model_snapshot: Object.freeze({ '0.1.0': pinsOf('18e3b827e66a14605591fc345eb82192544a1bfd06f6c7f10efab140914b1754', 'bad850a6dcb1761726998eaf54889b620bf882cf6eb3a2a3cc5dd19b56df52aa') }),
});

describe('the schema-evolution gate', () => {
  it('an existing version\'s pins never change, a new version adds its own, and nothing is removed: every version each kind lists is pinned here as it was published', () => {
    for (const k of KINDS) {
      assert.ok(PINS_EVER[k.type], `${k.type} is registered without its pins in this test; add them, as mcp/HARNESS_ONBOARDING.md step 1 says`);
      for (const [version, pins] of Object.entries(PINS_EVER[k.type])) {
        assert.ok(Object.prototype.hasOwnProperty.call(k.schemaVersions, version), `${k.type} ${version} was published and is no longer listed: a version is never removed`);
        assert.deepEqual({ ...k.schemaVersions[version] }, { ...pins }, `${k.type} ${version}'s pins changed: an existing version's pins never change, a new version adds its own (HOW_WE_BUILD §4, the schema-evolution gate)`);
      }
      for (const version of Object.keys(k.schemaVersions)) assert.ok(PINS_EVER[k.type][version], `${k.type} lists ${version}, not pinned in this test: a new version adds its line here`);
    }
  });
});

describe('every fixture bundle keeps its old verdict', () => {
  assert.equal(FIXTURES.length, 6, 'the six fixture bundles are there');
  for (const fx of FIXTURES) {
    it(`${fx.rel}: ${fx.verdict}, its carried schemas the pair its profile names, the schema check's words unchanged`, () => {
      const r = verifyBundle(fx.dir, { pinned: parseMap(EXCERPT) });
      assert.equal(r.verdict, fx.verdict);
      assert.deepEqual([byId(r, 'schema').status, byId(r, 'schema').code, byId(r, 'schema').reason], ['pass', 'ok', SCHEMA_PASS]);
      for (const role of store.ROLES) assert.equal(sha256Prefixed(fs.readFileSync(path.join(fx.dir, 'schemas', role))), FIRST_PAIR[role], role);
    });
  }
});

// ---- a second type, registered in a scratch copy --------------------------------

const REM = Object.freeze({ type: 'rem_session', profile: 'rem-session-assurance', version: '0.1.0' });

// Register rem_session in a copy of shared/assurance (without its tests),
// as a new harness would: publish an envelope that lists it, beside the
// others; a profile naming that envelope; a registry entry. Returns the
// copy's folder, the new envelope's fingerprint and bytes.
function registerSecondType(root) {
  const copy = path.join(root, 'shared', 'assurance');
  fs.cpSync(LAYER, copy, { recursive: true, filter: (src) => path.relative(LAYER, src).split(path.sep)[0] !== 'test' });

  const first = JSON.parse(store.readPublished(FIRST_PAIR[ENVELOPE]).toString('utf8'));
  const next = { ...first, title: 'AEIIEA record envelope, v0.2', properties: { ...first.properties, artifactType: { type: 'string', enum: ['symposium_session', REM.type] } } };
  const envelopeBytes = Buffer.from(JSON.stringify(next, null, 2) + '\n');
  const envelopeFp = sha256Prefixed(envelopeBytes);
  fs.writeFileSync(path.join(copy, 'schemas', 'published', `${envelopeFp.slice(7)}.json`), envelopeBytes);

  const storeFile = path.join(copy, 'schemas', 'store.js');
  const storeSrc = fs.readFileSync(storeFile, 'utf8');
  const lastEntry = `  '${FIRST_PAIR[INDEX_LINE]}': Object.freeze({ role: 'index-line.schema.json', title: 'AEIIEA index line, v0.1', published: '2026-10-11' }),\n`;
  assert.equal(storeSrc.split(lastEntry).length, 2, 'the store lists the first pair as written');
  fs.writeFileSync(storeFile, storeSrc.replace(lastEntry, `${lastEntry}  '${envelopeFp}': Object.freeze({ role: 'envelope.schema.json', title: 'AEIIEA record envelope, v0.2', published: '2026-10-16' }),\n`));

  fs.writeFileSync(path.join(copy, 'profiles', 'rem-session-assurance.js'), `'use strict';
// A second type's profile, for the scratch registration only: the core
// checks and nothing of its own, held to the envelope that lists its type.
module.exports = {
  name: '${REM.profile}',
  version: '${REM.version}',
  appliesTo: '${REM.type}',
  requires: Object.freeze([]),
  materials: Object.freeze([]),
  capabilities: Object.freeze([]),
  checkIds: Object.freeze([]),
  checks: Object.freeze([]),
  locateCommit(record) { return typeof record.codeCommit === 'string' ? record.codeCommit : null; },
  capabilityCarried() { return false; },
};
`);

  // Since stop 2, a kind is registered by a row in the registry of record kinds (kinds.js), which
  // the harness, the exporter and the Explorer read too; the profile registry names the module.
  const kindsFile = path.join(copy, 'kinds.js');
  const kindsSrc = fs.readFileSync(kindsFile, 'utf8');
  // Its row goes after the debate kind's (since stop 4 the rows not live follow it).
  const rowEnd = "    registered: '2026-03-13',\n  }),\n";
  assert.equal(kindsSrc.split(rowEnd).length, 2, 'the debate kind\'s row as written');
  fs.writeFileSync(kindsFile, kindsSrc.replace(rowEnd, `    registered: '2026-03-13',
  }),
  Object.freeze({
    type: '${REM.type}',
    live: true,
    filenamePrefix: 'rem',
    slugFrom: null,
    runTypes: Object.freeze(['runtime', 'calibration', 'canonical']),
    sources: Object.freeze({ rem_harness: 'synthetic' }),
    profile: Object.freeze({ name: '${REM.profile}', version: '${REM.version}' }),
    schemaVersions: Object.freeze({
      '0.1.0': Object.freeze({
        'envelope.schema.json': '${envelopeFp}',
        'index-line.schema.json': '${FIRST_PAIR[INDEX_LINE]}',
      }),
    }),
    registered: '2026-10-16',
  }),
`));

  const registryFile = path.join(copy, 'profiles', 'registry.js');
  const registrySrc = fs.readFileSync(registryFile, 'utf8');
  const requireLine = 'const symposiumSession = require(\'./symposium-session-assurance\');\n';
  const modulesLine = 'const MODULES = Object.freeze({ [symposiumSession.name]: symposiumSession });\n';
  assert.equal(registrySrc.split(requireLine).length, 2, 'the registry requires the one profile as written');
  assert.equal(registrySrc.split(modulesLine).length, 2, 'the registry\'s one module as written');
  fs.writeFileSync(registryFile, registrySrc
    .replace(requireLine, `${requireLine}const remSession = require('./rem-session-assurance');\n`)
    .replace(modulesLine, 'const MODULES = Object.freeze({ [symposiumSession.name]: symposiumSession, [remSession.name]: remSession });\n'));
  return { copy, envelopeFp, envelopeBytes };
}

// A rem_session record and its index line, made as a harness of that type
// would store them.
function remInputs() {
  const sessionId = 'rem_2026-10-16T12-00-00-000Z_0123456789abcdef';
  const record = { artifactType: REM.type, schemaVersion: '0.1.0', sessionId, source: 'rem_harness', origin: 'synthetic', intent: 'scratch registration of a second type', createdBy: 'schema-store.test.js', codeCommit: null, body: { note: 'a record of the second type' } };
  const recordBytes = Buffer.from(JSON.stringify(record, null, 2));
  const recordFilename = 'rem-scratch-0123456789abcdef-2026-10-16T120000000Z.json';
  const line = { timestamp: '2026-10-16T12:00:01.000Z', artifactType: REM.type, runType: 'runtime', sessionId, schemaVersion: '0.1.0', source: record.source, origin: record.origin, intent: record.intent, createdBy: record.createdBy, key: `${REM.type}/0.1.0/runtime/${recordFilename}`, sha256: sha256Prefixed(recordBytes) };
  return {
    recordBytes, recordFilename, indexLineBytes: Buffer.from(JSON.stringify(line) + '\n'), snapshotBytes: null,
    custody: { fetchedAt: '2026-10-16T12:00:02.000Z', fetchedBy: 'the test', keyPrefix: '', repository: 'https://github.com/DeMEdPit/personal-lab', locator: null, notes: [] },
    generatedAt: '2026-10-16T12:00:03.000Z', generatorCommit: null,
  };
}

function loadBrowserCopy(source) {
  const sandbox = { TextEncoder, TextDecoder };
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox, { filename: 'aeiiea-verify.browser.js' });
  return sandbox.AeiieaVerify;
}

describe('a second type registered in a scratch copy (rem_session)', () => {
  let root; let scratch; let reg; let remBuilt; let pgFiles; let pg01Files;
  before(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'aeiiea-u2-'));
    reg = registerSecondType(root);
    scratch = {
      verify: require(path.join(reg.copy, 'verify.js')),
      bundle: require(path.join(reg.copy, 'bundle.js')),
      resolve: require(path.join(reg.copy, 'resolve.js')),
      build: require(path.join(reg.copy, 'browser', 'build.js')),
    };
    remBuilt = scratch.bundle.buildBundle({ ...remInputs(), pinned: scratch.resolve.parseMap(EXCERPT) });
    pgFiles = readTree(F.BUNDLE_V02_DIR);
    pg01Files = readTree(F.BUNDLE_DIR);
  });
  after(() => { if (root) fs.rmSync(root, { recursive: true, force: true }); });
  const scratchVerify = (files, name = 'bundle') => scratch.verify.verifyFiles(files, { name, pinned: scratch.resolve.parseMap(EXCERPT) });

  it('registering it changes no byte any existing bundle relies on: three files gain one entry each (the registry\'s row, the profile\'s module, the store\'s schema) and two are added; every published schema and every other file is as it was', () => {
    const before = readTree(LAYER); const afterTree = readTree(reg.copy);
    for (const p of [...before.keys()]) if (p.startsWith('test/')) before.delete(p);
    const changed = [...before.keys()].filter((p) => afterTree.has(p) && !afterTree.get(p).equals(before.get(p))).sort();
    const added = [...afterTree.keys()].filter((p) => !before.has(p)).sort();
    const removed = [...before.keys()].filter((p) => !afterTree.has(p));
    assert.deepEqual(changed, ['kinds.js', 'profiles/registry.js', 'schemas/store.js']);
    assert.deepEqual(added, ['profiles/rem-session-assurance.js', `schemas/published/${reg.envelopeFp.slice(7)}.json`]);
    assert.deepEqual(removed, []);
    for (const fp of Object.values(FIRST_PAIR)) assert.ok(afterTree.get(`schemas/${store.storeFile(fp)}`).equals(before.get(`schemas/${store.storeFile(fp)}`)), fp);
  });

  it('the scratch registry selects each type\'s own profile, and each kind\'s list names its own envelope for its version', () => {
    const { selectProfile: select } = require(path.join(reg.copy, 'profiles', 'registry.js'));
    const { schemasFor: pairOf } = require(path.join(reg.copy, 'kinds.js'));
    assert.deepEqual({ ...pairOf('symposium_session', '1.3.0') }, { ...FIRST_PAIR });
    assert.deepEqual([select(REM.type).name, select(REM.type).version, pairOf(REM.type, '0.1.0')[ENVELOPE]], [REM.profile, REM.version, reg.envelopeFp]);
    assert.equal(pairOf(REM.type, '1.3.0'), null, 'a version the kind has not published is none');
  });

  for (const fx of FIXTURES) {
    it(`every fixture gives the very result it gives today: ${fx.rel}`, () => {
      const today = plain(verifyBundle(fx.dir, { pinned: parseMap(EXCERPT) }));
      const withSecondType = plain(scratch.verify.verifyBundle(fx.dir, { pinned: scratch.resolve.parseMap(EXCERPT) }));
      assert.deepEqual(withSecondType, today);
      assert.equal(withSecondType.verdict, fx.verdict);
    });
  }

  it('a rem_session record verifies under its own profile, its bundle carrying the envelope that profile names', () => {
    assert.ok(remBuilt.files.get(`schemas/${ENVELOPE}`).equals(reg.envelopeBytes), 'the writer packs the envelope the record\'s profile names');
    assert.equal(sha256Prefixed(remBuilt.files.get(`schemas/${INDEX_LINE}`)), FIRST_PAIR[INDEX_LINE]);
    const r = scratchVerify(remBuilt.files, remBuilt.folderName);
    assert.deepEqual(r.profile, { name: REM.profile, version: REM.version });
    assert.equal(r.profileMissing, null);
    assert.deepEqual([byId(r, 'schema').status, byId(r, 'schema').reason], ['pass', SCHEMA_PASS]);
    assert.deepEqual(failing(r), []);
    assert.equal(r.verdict, 'pass');
  });

  it('the verifier as it is today refuses that bundle, never passes it: no profile for the type, and an envelope it has not published', () => {
    const r = verifyFiles(remBuilt.files, { name: remBuilt.folderName, pinned: parseMap(EXCERPT) });
    assert.equal(r.profile, null);
    assert.equal(byId(r, 'profile').code, 'profile_missing');
    assert.equal(byId(r, 'schema').code, 'schema_copy_differs');
    assert.equal(byId(r, 'schema').reason, `the carried \`schemas/${ENVELOPE}\` is not the schema this verifier applies`);
    assert.ok(byId(r, 'schema').detail.problems.includes(`artifactType "${REM.type}" is not registered`));
    assert.equal(r.verdict, 'fail');
  });

  it('a symposium bundle carrying the newer published envelope fails, named as the published schema it is, not the one its profile applies; the frozen 0.1 bundle the same', () => {
    for (const [name, files] of [['v0.2', pgFiles], ['v0.1', pg01Files]]) {
      const r = scratchVerify(withFiles(files, { [`schemas/${ENVELOPE}`]: reg.envelopeBytes }), name);
      assert.deepEqual(failing(r), ['schema'], name);
      assert.equal(byId(r, 'schema').code, 'schema_copy_differs', name);
      assert.equal(byId(r, 'schema').reason, `the carried \`schemas/${ENVELOPE}\` is the published schema ${reg.envelopeFp}, not the ${FIRST_PAIR[ENVELOPE]} that the record's schemaVersion 1.3.0 names in its kind's list applies`, name);
      assert.equal(r.verdict, 'fail', name);
    }
  });

  it('the downgrade: a rem_session bundle carrying the older published envelope fails, though that envelope is published and the record would satisfy most of it', () => {
    const r = scratchVerify(withFiles(remBuilt.files, { [`schemas/${ENVELOPE}`]: store.readPublished(FIRST_PAIR[ENVELOPE]) }), remBuilt.folderName);
    assert.deepEqual(failing(r), ['schema']);
    assert.equal(byId(r, 'schema').code, 'schema_copy_differs');
    assert.equal(byId(r, 'schema').reason, `the carried \`schemas/${ENVELOPE}\` is the published schema ${FIRST_PAIR[ENVELOPE]}, not the ${reg.envelopeFp} that the record's schemaVersion 0.1.0 names in its kind's list applies`);
    assert.equal(byId(r, 'schema').detail.problems.length, 1, 'the record still satisfies the envelope its profile names');
    assert.equal(r.verdict, 'fail');
  });

  it('a published schema in the other role\'s place fails, and so does a carried copy with one byte changed', () => {
    const swapped = scratchVerify(withFiles(pgFiles, { [`schemas/${ENVELOPE}`]: store.readPublished(FIRST_PAIR[INDEX_LINE]) }));
    assert.equal(byId(swapped, 'schema').reason, `the carried \`schemas/${ENVELOPE}\` is the published schema ${FIRST_PAIR[INDEX_LINE]}, not the ${FIRST_PAIR[ENVELOPE]} that the record's schemaVersion 1.3.0 names in its kind's list applies`);
    const edited = Buffer.from(reg.envelopeBytes); edited[edited.length - 2] ^= 1;
    const r = scratchVerify(withFiles(remBuilt.files, { [`schemas/${ENVELOPE}`]: edited }), remBuilt.folderName);
    assert.equal(byId(r, 'schema').reason, `the carried \`schemas/${ENVELOPE}\` is not the schema this verifier applies`);
    for (const x of [swapped, r]) assert.equal(x.verdict, 'fail');
  });

  it('a bundle cannot choose: a symposium bundle whose bundle.json declares the second type\'s profile and carries its envelope is still held to the symposium pair', () => {
    const b = JSON.parse(pgFiles.get('bundle.json').toString('utf8'));
    b.verification.profile = REM.profile; b.verification.profileVersion = REM.version;
    const r = scratchVerify(withFiles(pgFiles, { 'bundle.json': Buffer.from(JSON.stringify(b, null, 2) + '\n'), [`schemas/${ENVELOPE}`]: reg.envelopeBytes }));
    assert.deepEqual(r.profile, { name: 'symposium-session-assurance', version: '0.2.0' });
    assert.match(byId(r, 'schema').reason, new RegExp(`not the ${FIRST_PAIR[ENVELOPE]} that the record's schemaVersion 1\\.3\\.0 names in its kind's list applies$`));
    assert.equal(byId(r, 'projection-consistency').status, 'fail', 'the declaration is compared, never trusted');
    assert.equal(r.verdict, 'fail');
  });

  it('a store file that does not hash to its name is a verifier defect, counted as a failure, never applied', () => {
    const file = path.join(reg.copy, 'schemas', 'published', `${reg.envelopeFp.slice(7)}.json`);
    const good = fs.readFileSync(file);
    try {
      fs.writeFileSync(file, Buffer.concat([good, Buffer.from(' ')]));
      const r = scratchVerify(remBuilt.files, remBuilt.folderName);
      assert.deepEqual([byId(r, 'schema').status, byId(r, 'schema').code], ['fail', 'check_threw']);
      assert.match(byId(r, 'schema').reason, /does not hash to its name/);
      assert.equal(r.verdict, 'fail');
    } finally { fs.writeFileSync(file, good); }
  });

  it('the scratch copy\'s browser build follows the same rule: it embeds the new envelope, and on every case above equals the scratch command line', () => {
    const api = loadBrowserCopy(scratch.build.build());
    const run = (files, name) => plain(api.verifyFiles(files, { name, pinned: api.parseMap(new Uint8Array(EXCERPT)) }));
    const cases = [
      ['the rem_session bundle', remBuilt.files],
      ['the downgrade', withFiles(remBuilt.files, { [`schemas/${ENVELOPE}`]: store.readPublished(FIRST_PAIR[ENVELOPE]) })],
      ['a symposium bundle with the newer envelope', withFiles(pgFiles, { [`schemas/${ENVELOPE}`]: reg.envelopeBytes })],
      ...FIXTURES.map((fx) => [fx.rel, readTree(fx.dir)]),
    ];
    for (const [name, files] of cases) assert.deepEqual(run(files, name), plain(scratchVerify(files, name)), name);
    assert.equal(run(remBuilt.files, 'bundle').verdict, 'pass');
    assert.equal(run(cases[1][1], 'bundle').verdict, 'fail');
  });
});
