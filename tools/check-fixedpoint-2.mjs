// Gate for GVP-FixedPoint/2 (spec §2.1.3) — and, just as importantly, a gate proving /1 did NOT move.
//
// Checks, in order:
//   1. every /2 vector re-derives byte-for-byte from its fixed point
//   2. dataVintage precision is significant — YYYY, YYYY-MM, YYYY-MM-DD hash differently
//   3. every non-conforming vintage is refused (these are the /1-legal values that caused the split)
//   4. /1 is frozen: vectors/expected.json still re-derives unchanged under the same canonicalizer
//   5. the public API enforces the rule: gvpHash(fp, { rule: 'GVP-FixedPoint/2' }) hashes every valid /2
//      vector identically and refuses every reject-set vintage, bad member set and unknown rule, while
//      the default (/1) still hashes all of them unchanged
//   6. the Python reference (ref/py/gvp.py) passes the same cases via tools/check-fixedpoint-2.py
//      (skipped, and printed as SKIP, only when no Python interpreter is found)
//
// Exit 0 only if all hold. Run: node tools/check-fixedpoint-2.mjs
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { canonicalize, isConformantVintage, gvpHash, hooks, VINTAGE_RE } from '../ref/js/gvp.mjs';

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
for (const bad of ['2026-02-30', '2026-13', '2025-02-29', '2026-00', '0000', '0001-02-29']) {
  const msg = refusal(() => gvpHash({ ...fp0, dataVintage: bad }, R2));
  ok(msg !== null && msg.includes('real calendar date'), `/2 refuses ${JSON.stringify(bad)} as not a real calendar date`, msg ?? 'hashed');
}
for (const bad of ['2026\n', '2026-7', String.fromCharCode(0x662, 0x660, 0x662, 0x666)]) {
  ok(refusal(() => gvpHash({ ...fp0, dataVintage: bad }, R2)) !== null, `/2 refuses ${JSON.stringify(bad)} (grammar)`);
}
for (const good of ['0004-02-29']) ok(isConformantVintage(good) === true, `accept ${JSON.stringify(good)}`);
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
if (!ran) console.log('SKIP  python reference: no interpreter found (set GVP_PYTHON to run it)');

console.log(`\n${fail === 0 ? 'PASS' : 'FAIL'}: ${fail} failure(s)`);
process.exit(fail === 0 ? 0 : 1);
