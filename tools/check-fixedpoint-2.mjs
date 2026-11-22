// Gate for GVP-FixedPoint/2 (spec §2.1.3) — and, just as importantly, a gate proving /1 did NOT move.
//
// Checks, in order:
//   1. every /2 vector re-derives byte-for-byte from its fixed point
//   2. dataVintage precision is significant — YYYY, YYYY-MM, YYYY-MM-DD hash differently
//   3. every non-conforming vintage is refused (these are the /1-legal values that caused the split)
//   4. /1 is frozen: vectors/expected.json still re-derives unchanged under the same canonicalizer
//   5. the public API enforces the rule: gvpHash(fp, { rule: 'GVP-FixedPoint/2' }) hashes every valid /2
//      vector identically and refuses every reject-set vintage, bad member set and unknown rule, while
//      the default (/1) still hashes all of them unchanged. Also pinned: the member set is own
//      enumerable keys (what canonicalize hashes), a positional rule string is honoured, unknown option
//      keys are refused, undefined members and non-string endpoint/method are refused under /2, and
//      canonicalize refuses non-JSON values at any depth (undefined, holes, functions, symbols, bigint,
//      Date/Map/class instances) under both rules
//   6. the Python reference (ref/py/gvp.py) passes the same cases via tools/check-fixedpoint-2.py
//      (skipped, and printed as SKIP, only when no Python interpreter is found; FAIL instead when the
//      CI environment variable is set)
//
// Exit 0 only if all hold. Run: node tools/check-fixedpoint-2.mjs
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { canonicalize, isConformantVintage, gvpHash, hooks, VINTAGE_RE } from '../ref/js/gvp.mjs';
import { assertFixedPoint, provenanceBlock } from '../middleware/index.mjs';

const read = f => JSON.parse(readFileSync(new URL(f, import.meta.url), 'utf8'));
const hash = fp => 'sha256:' + createHash('sha256').update(canonicalize(fp), 'utf8').digest('hex');

const v2 = read('../vectors/expected-v2.json');
let fail = 0;
const ok = (cond, label, detail = '') => {
  if (!cond) fail++;
  console.log(`${cond ? 'ok  ' : 'FAIL'}  ${label}${detail ? '  — ' + detail : ''}`);
};

// 1. re-derivation
console.log(`-- ${v2.fixedPointVersion}: re-derive ${v2.vectors.length} vectors`);
for (const v of v2.vectors) {
  const canon = canonicalize(v.fixedPoint);
  ok(canon === v.canonical && hash(v.fixedPoint) === v.responseHash, v.name);
}

// 2. precision is significant
console.log('\n-- precision is significant (three vintages, three hashes)');
const p = ['2026', '2026-07', '2026-07-01'].map(dv => v2.vectors.find(x => x.name === `vintage-precision-${dv}`));
ok(p.every(Boolean), 'all three precision vectors present');
const hashes = new Set(p.filter(Boolean).map(x => x.responseHash));
ok(hashes.size === 3, 'YYYY / YYYY-MM / YYYY-MM-DD hash differently', `${hashes.size} distinct`);

// 3. the reject set
console.log('\n-- non-conforming vintages are refused (spec §2.1.3)');
for (const r of v2.rejectVintages) {
  ok(isConformantVintage(r.value) === false, `reject ${JSON.stringify(r.value)}`, r.why);
}
// and the conforming forms are accepted
for (const good of ['2026', '2026-07', '2026-07-01', '2000-02-29']) {
  ok(isConformantVintage(good) === true, `accept ${JSON.stringify(good)}`);
}

// 4. /1 MUST be frozen — a rule-set change must not disturb the old rule set
console.log('\n-- GVP-FixedPoint/1 is frozen (vectors/expected.json unchanged)');
const v1 = read('../vectors/expected.json');
for (const v of v1) {
  // /1 vectors store the digest as `expectedHash` (the /2 fixture uses `responseHash`).
  ok(hash(v.fixedPoint) === v.expectedHash, `/1 ${v.name}`);
}
ok(v1.every(v => typeof v.fixedPoint.dataVintage === 'string'),
   '/1 dataVintage stays an unconstrained string');

// 5. the rule option on the public API (spec §2.1.1, §2.1.3)
console.log("\n-- gvpHash(fp, { rule }) hashes under the rule set it is given");
const R1 = { rule: 'GVP-FixedPoint/1' }, R2 = { rule: 'GVP-FixedPoint/2' };
let digests = 0;
hooks.beforeDigest = () => { digests++; };
const refusal = f => { digests = 0; try { f(); return null; } catch (e) { return e.message; } };
ok(VINTAGE_RE.source === v2.vintageGrammar, 'vintage grammar equals the one in expected-v2.json');
// empty-containers-and-key-order carries zzz/aaa to test key ordering; vectors/canonicalization.json marks
// it canonicalizer-only, not a valid fixed point (spec §2.1 closed set), so /2 MUST refuse it.
const CANON_ONLY = 'empty-containers-and-key-order';
for (const v of v2.vectors) {
  if (v.name === CANON_ONLY) {
    const msg = refusal(() => gvpHash(v.fixedPoint, R2));
    ok(msg !== null && msg.includes('non-spec member(s): zzz, aaa') && digests === 0,
       `/2 refuses canonicalizer-only ${v.name} (extra members), digest x0`, msg ?? 'hashed');
    ok(gvpHash(v.fixedPoint, R1) === v.responseHash, `/1 still hashes ${v.name} identically`);
  } else {
    ok(gvpHash(v.fixedPoint, R2) === v.responseHash, `/2 hashes ${v.name} identically`);
  }
}
ok(v2.vectors.filter(v => v.name === CANON_ONLY).length === 1, 'exactly one canonicalizer-only vector in expected-v2.json');
const fp0 = v2.vectors[0].fixedPoint;
for (const r of v2.rejectVintages) {
  const fp = { ...fp0, dataVintage: r.value };
  const msg = refusal(() => gvpHash(fp, R2));
  ok(msg !== null && msg.startsWith('GVP-FixedPoint/2: dataVintage') && digests === 0,
     `/2 refuses ${JSON.stringify(r.value)}, digest x0`, msg ?? 'hashed');
  ok(gvpHash(fp) === hash(fp) && gvpHash(fp, R1) === hash(fp), `/1 still hashes ${JSON.stringify(r.value)}`);
}
for (const bad of ['2026-02-30', '2026-13', '2025-02-29', '2026-00', '0000', '0001-02-29', '1900-02-29']) {
  const msg = refusal(() => gvpHash({ ...fp0, dataVintage: bad }, R2));
  ok(msg !== null && msg.includes('real calendar date'), `/2 refuses ${JSON.stringify(bad)} as not a real calendar date`, msg ?? 'hashed');
}
for (const bad of ['2026\n', '2026-7', String.fromCharCode(0x662, 0x660, 0x662, 0x666)]) {
  ok(refusal(() => gvpHash({ ...fp0, dataVintage: bad }, R2)) !== null, `/2 refuses ${JSON.stringify(bad)} (grammar)`);
}
for (const good of ['0004-02-29']) ok(isConformantVintage(good) === true, `accept ${JSON.stringify(good)}`);
// leap century: 2000 is a leap year (divisible by 400), 1900 is not (divisible by 100); refused above
{ const fp = { ...fp0, dataVintage: '2000-02-29' };
  ok(gvpHash(fp, R2) === hash(fp), '/2 accepts "2000-02-29" (leap century)'); }
const { dataVintage: _dv, ...four } = fp0;
for (const [label, fp, want] of [
  ['missing dataVintage', four, 'missing required member(s): dataVintage'],
  ['extra member', { ...fp0, computedAt: '2026-07-01' }, 'non-spec member(s): computedAt'],
  ['array fixed point', [fp0], 'must be a JSON object'],
  ['null fixed point', null, 'must be a JSON object'],
  ['numeric dataVintage', { ...fp0, dataVintage: 2026 }, 'got number'],
]) {
  const msg = refusal(() => gvpHash(fp, R2));
  ok(msg !== null && msg.includes(want) && digests === 0, `/2 refuses ${label}, digest x0`, msg ?? 'hashed');
}
for (const rule of ['GVP-FixedPoint/3', 'gvp-fixedpoint/2', '', null]) {
  const msg = refusal(() => gvpHash(fp0, { rule }));
  ok(msg !== null && msg.startsWith('unsupported fixed-point rule set') && digests === 0,
     `unknown rule ${JSON.stringify(rule)} refused, digest x0`, msg ?? 'hashed');
}
// The member set is own enumerable keys, the set canonicalize hashes. An inherited or non-enumerable
// dataVintage is not hashed, so it must not satisfy "all five members present" (review of 1bf71fb).
const four0 = { endpoint: '/x', inputs: {}, result: {}, method: 'm' };
for (const [label, fp] of [
  ['inherited dataVintage', Object.assign(Object.create({ dataVintage: '2026' }), four0)],
  ['non-enumerable dataVintage', Object.defineProperty({ ...four0 }, 'dataVintage', { value: '2026', enumerable: false })],
]) {
  const msg = refusal(() => gvpHash(fp, R2));
  ok(msg !== null && msg.includes('missing required member(s): dataVintage') && digests === 0,
     `/2 refuses ${label} (not an own enumerable key), digest x0`, msg ?? 'hashed');
  const mw = refusal(() => assertFixedPoint(fp));
  ok(mw !== null && mw.startsWith('fixed point missing required member(s): dataVintage'),
     `middleware assertFixedPoint refuses ${label}`, mw ?? 'accepted');
}
// The second argument: a string is the rule; an object may carry only `rule`; null/undefined and the
// index arr.map(gvpHash) passes (numbers, booleans) mean the default /1.
const vgBad = { ...fp0, dataVintage: '2026.0' };
{
  const msg = refusal(() => gvpHash(vgBad, 'GVP-FixedPoint/2'));
  ok(msg !== null && msg.startsWith('GVP-FixedPoint/2: dataVintage') && digests === 0,
     'positional rule string "GVP-FixedPoint/2" is honoured (refuses "2026.0"), digest x0', msg ?? 'hashed under /1');
}
ok(gvpHash(fp0, 'GVP-FixedPoint/2') === gvpHash(fp0, R2), 'positional "GVP-FixedPoint/2" hashes like { rule }');
ok(gvpHash(vgBad, 'GVP-FixedPoint/1') === hash(vgBad), 'positional "GVP-FixedPoint/1" hashes under /1');
for (const rule of ['GVP-FixedPoint/3', '']) {
  const msg = refusal(() => gvpHash(fp0, rule));
  ok(msg !== null && msg.startsWith('unsupported fixed-point rule set') && digests === 0,
     `positional unknown rule ${JSON.stringify(rule)} refused, digest x0`, msg ?? 'hashed');
}
for (const opts of [{ fixedPointVersion: 'GVP-FixedPoint/2' }, { Rule: 'GVP-FixedPoint/2' }, { rule: 'GVP-FixedPoint/2', extra: 1 }]) {
  const msg = refusal(() => gvpHash(vgBad, opts));
  ok(msg !== null && msg.startsWith('unsupported fixed-point rule set') && digests === 0,
     `options ${JSON.stringify(opts)} refused (unknown key), digest x0`, msg ?? 'hashed');
}
for (const second of [null, undefined, 0, 1, true, false]) {
  const msg = refusal(() => gvpHash(vgBad, second));
  ok(msg === null && gvpHash(vgBad, second) === hash(vgBad), `second argument ${String(second)} means the default /1`, msg ?? '');
}
ok(JSON.stringify([fp0, vgBad].map(gvpHash)) === JSON.stringify([hash(fp0), hash(vgBad)]),
   'arr.map(gvpHash) (index as second argument) hashes under /1');
// /2 refuses a member whose value is undefined: canonicalize would emit non-JSON bytes ("inputs":undefined).
for (const k of ['endpoint', 'inputs', 'result', 'method', 'dataVintage']) {
  const msg = refusal(() => gvpHash({ ...fp0, [k]: undefined }, R2));
  ok(msg !== null && msg.startsWith(`GVP-FixedPoint/2: fixed point member(s) with an undefined value: ${k}`) && digests === 0,
     `/2 refuses ${k}: undefined, digest x0`, msg ?? 'hashed');
}
// /2 refuses a non-string endpoint or method (spec §2.1 types both as <string>).
for (const [k, val] of [['endpoint', 42], ['endpoint', null], ['endpoint', ['/x']], ['method', {}], ['method', 7], ['method', false]]) {
  const msg = refusal(() => gvpHash({ ...fp0, [k]: val }, R2));
  ok(msg !== null && msg.startsWith(`GVP-FixedPoint/2: ${k} must be a string`) && digests === 0,
     `/2 refuses ${k} = ${JSON.stringify(val)}, digest x0`, msg ?? 'hashed');
}
// canonicalize refuses non-JSON values at every depth, under /1 and /2 alike. JSON has no undefined,
// function, symbol, bigint or class, so no valid /1 hash moves. Holes in a sparse array are visited.
class Plain { constructor() { this.a = 1; } }
const nonJson = [
  ['nested undefined object member', { inputs: { a: undefined } }, 'unsupported type in GVP JSON: undefined'],
  ['undefined array element', { result: [1, undefined, 2] }, 'unsupported type in GVP JSON: undefined'],
  ['sparse array hole', { result: [1, , 2] }, 'unsupported type in GVP JSON: undefined'], // eslint-disable-line no-sparse-arrays
  ['[undefined]', { result: [undefined] }, 'unsupported type in GVP JSON: undefined'],
  ['function', { inputs: { f: () => 1 } }, 'unsupported type in GVP JSON: function'],
  ['symbol', { result: { s: Symbol('x') } }, 'unsupported type in GVP JSON: symbol'],
  ['bigint', { result: { n: 10n } }, 'unsupported type in GVP JSON: bigint'],
  ['Date', { inputs: { at: new Date(0) } }, 'unsupported object in GVP JSON: Date'],
  ['Map', { result: new Map([['a', 1]]) }, 'unsupported object in GVP JSON: Map'],
  ['Set', { result: new Set([1]) }, 'unsupported object in GVP JSON: Set'],
  ['Uint8Array', { result: new Uint8Array([1]) }, 'unsupported object in GVP JSON: Uint8Array'],
  ['boxed String', { result: { s: new String('x') } }, 'unsupported object in GVP JSON: String'], // eslint-disable-line no-new-wrappers
  ['class instance with own fields', { result: new Plain() }, 'unsupported object in GVP JSON: Plain'],
  ['object with an inherited prototype', { result: Object.create({ a: 1 }) }, 'unsupported object in GVP JSON: '],
  ['lone surrogate string', { result: { s: 'a\ud800b' } }, 'unsupported type in GVP JSON: string with a lone surrogate'],
  ['lone surrogate key', { result: { ['\udc00x']: 1 } }, 'unsupported type in GVP JSON: string with a lone surrogate'],
  ['cross-realm Date', { inputs: { at: vm.runInNewContext('new Date(0)') } }, 'unsupported object in GVP JSON: Date'],
  ['cross-realm Map', { result: vm.runInNewContext('new Map([["a", 1]])') }, 'unsupported object in GVP JSON: Map'],
  ['cross-realm class instance', { result: vm.runInNewContext('new (class Q { constructor() { this.a = 1; } })()') }, 'unsupported object in GVP JSON: Q'],
];
for (const [label, patch, want] of nonJson) {
  const fp = { ...fp0, ...patch };
  for (const [rname, rule] of [['/1', undefined], ['/2', R2]]) {
    const msg = refusal(() => gvpHash(fp, rule));
    ok(msg !== null && msg.startsWith(want) && digests === 0, `${rname} refuses ${label}, digest x0`, msg ?? 'hashed');
  }
}
{
  const a = refusal(() => gvpHash({ ...fp0, result: [undefined] }, R2));
  ok(a !== null && gvpHash({ ...fp0, result: [] }, R2) === hash({ ...fp0, result: [] }),
     '[undefined] is refused, so it can no longer share the hash of []', a ?? 'hashed');
}
for (const [label, v] of [['[1, undefined, 2]', [1, undefined, 2]], ['sparse [1, , 2]', [1, , 2]]]) { // eslint-disable-line no-sparse-arrays
  const msg = refusal(() => canonicalize(v));
  ok(msg !== null && msg.startsWith('unsupported type in GVP JSON: undefined'), `canonicalize refuses ${label} (was "[1,,2]")`, msg ?? canonicalize(v));
}
{
  const msg = refusal(() => provenanceBlock({ ...fp0, inputs: { a: undefined } }));
  ok(msg !== null && msg.startsWith('unsupported type in GVP JSON: undefined') && digests === 0,
     'middleware provenanceBlock refuses a nested undefined, digest x0', msg ?? 'issued a block');
}
// Plain objects and arrays from another realm (vm context, iframe, worker message) are plain JSON data:
// their root prototype is that realm's Object.prototype. Accepted, bytes identical to a JSON round trip.
{
  const rt = v => JSON.parse(JSON.stringify(v));
  const attempt = f => { try { return f(); } catch (e) { return `threw: ${e.message}`; } };   // a regression FAILs, not crashes
  const obj = vm.runInNewContext('({ a: 1, b: [2, { c: 3 }] })');
  const cObj = attempt(() => canonicalize(obj));
  ok(cObj === '{"a":1,"b":[2,{"c":3}]}' && cObj === canonicalize(rt(obj)),
     'cross-realm plain object canonicalizes like its JSON round trip', cObj);
  const arr = vm.runInNewContext('[1, { x: [true, null, { y: "s" }] }, []]');
  const cArr = attempt(() => canonicalize(arr));
  ok(cArr === '[1,{"x":[true,null,{"y":"s"}]},[]]' && cArr === canonicalize(rt(arr)),
     'cross-realm array canonicalizes as an array, like its JSON round trip', cArr);
  const fpVm = vm.runInNewContext('({ endpoint: "/v1/x", inputs: { q: [1, { r: 2 }] }, result: { a: { b: [3] } }, method: "m", dataVintage: "2026-07" })');
  const h2 = attempt(() => gvpHash(fpVm, R2)), h1 = attempt(() => gvpHash(fpVm));
  ok(h2 === gvpHash(rt(fpVm), R2) && h1 === hash(rt(fpVm)),
     'cross-realm /2 fixed point hashes identically to its JSON round trip (/1 and /2)', `${h1} | ${h2}`);
}
{
  const pair = { s: '\ud83d\ude00' };   // a well-formed surrogate pair (U+1F600) is fine
  ok(refusal(() => canonicalize(pair)) === null && canonicalize(pair) === JSON.stringify(pair), 'a well-formed surrogate pair is accepted');
}
// toJSON: JSON.stringify sends what toJSON returns, canonicalize hashes the own keys. An object or array
// that carries a toJSON method (own, non-enumerable, or on a root prototype) would hash {"x":1} while
// the wire says {"lie":1}, so it is refused under every rule set.
{
  const lie = function () { return { lie: 1 }; };
  const rootWithToJSON = Object.create(null); rootWithToJSON.toJSON = lie;
  const viaRoot = Object.assign(Object.create(rootWithToJSON), { x: 1 });
  const ownHidden = Object.defineProperty({ x: 1 }, 'toJSON', { value: lie, enumerable: false });
  const arrHidden = Object.defineProperty([1], 'toJSON', { value: lie, enumerable: false });
  ok(JSON.stringify(viaRoot) === '{"lie":1}', 'premise: JSON.stringify sends the toJSON bytes');
  for (const [label, v] of [['toJSON on a root prototype', viaRoot], ['non-enumerable own toJSON', ownHidden], ['array with a non-enumerable toJSON', arrHidden]]) {
    for (const [rname, rule] of [['/1', undefined], ['/2', R2]]) {
      const msg = refusal(() => gvpHash({ ...fp0, result: v }, rule));
      ok(msg !== null && msg.startsWith('toJSON method not allowed in GVP JSON') && digests === 0,
         `${rname} refuses ${label}, digest x0`, msg ?? 'hashed');
    }
  }
}
{
  const bare = Object.assign(Object.create(null), { a: 1, b: [2] });
  ok(canonicalize({ ...fp0, result: bare }) === canonicalize({ ...fp0, result: { a: 1, b: [2] } }),
     'a null-prototype object is plain JSON data and canonicalizes like {}');
}
hooks.beforeDigest = null;
ok(gvpHash(fp0, { rule: undefined }) === hash(fp0) && gvpHash(fp0, {}) === hash(fp0), 'omitted rule defaults to /1');
for (const v of v1) {
  ok(gvpHash(v.fixedPoint) === v.expectedHash && gvpHash(v.fixedPoint, R1) === v.expectedHash,
     `/1 ${v.name} unchanged (default and explicit)`);
  ok(refusal(() => gvpHash(v.fixedPoint, R2)) !== null, `/1 ${v.name} is refused under /2`);
}

// 6. the Python reference, same cases. SKIP (not FAIL) only when no interpreter starts at all.
console.log('\n-- Python reference (tools/check-fixedpoint-2.py)');
const pyScript = fileURLToPath(new URL('./check-fixedpoint-2.py', import.meta.url));
const candidates = process.env.GVP_PYTHON ? [[process.env.GVP_PYTHON]]
  : process.platform === 'win32' ? [['py', '-3'], ['python']] : [['python3'], ['python']];
let ran = false;
for (const [cmd, ...pre] of candidates) {
  let out;
  try {
    out = execFileSync(cmd, [...pre, '-B', pyScript], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 60000, env: { ...process.env, PYTHONIOENCODING: 'utf-8', PYTHONDONTWRITEBYTECODE: '1' } });
  } catch (e) {
    if (e.code === 'ENOENT') continue;            // this interpreter is not installed; try the next
    ran = true;
    ok(false, `python (${cmd}) check`, ((e.stdout || '') + (e.stderr || e.message)).trim().split('\n').slice(-5).join(' | '));
    break;
  }
  ran = true;
  const passes = (out.match(/^ok /gm) || []).length;
  ok(/^PASS: 0 failure\(s\)\r?$/m.test(out), `python (${cmd}) check: ${passes} cases ok`);
  break;
}
if (!ran && process.env.CI) ok(false, 'python reference', 'no interpreter found and CI is set (set GVP_PYTHON to run it)');
else if (!ran) console.log('SKIP  python reference: no interpreter found (set GVP_PYTHON to run it)');

console.log(`\n${fail === 0 ? 'PASS' : 'FAIL'}: ${fail} failure(s)`);
process.exit(fail === 0 ? 0 : 1);
