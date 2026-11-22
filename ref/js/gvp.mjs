// GVP reference implementation (JavaScript/TypeScript-compatible ESM) — the canonicalization + hash.
// This MUST produce byte-identical output to the Python reference (ref/py/gvp.py) for every
// conformance vector. Canonicalization is RFC 8785 (JCS); see spec/gvp-0.2.md §2.2.
import { createHash } from 'node:crypto';

const MAX_DEPTH = 100;

// GVP canonical JSON (normative, §Canonicalization):
//   - object keys sorted by UTF-16 code unit (JSON.stringify default), no whitespace
//   - arrays preserve order
//   - strings: JSON string escaping, non-ASCII emitted as raw UTF-8 (NOT \u-escaped)
//   - numbers: ECMAScript Number->String (integers have no decimal point; no +; no trailing zeros)
//   - booleans/null: true|false|null
export function canonicalize(value, depth = 0) {
  if (depth > MAX_DEPTH) throw new Error('input nesting too deep');
  if (Array.isArray(value)) return '[' + value.map(v => canonicalize(v, depth + 1)).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort()
      .map(k => JSON.stringify(k) + ':' + canonicalize(value[k], depth + 1)).join(',') + '}';
  }
  if (typeof value === 'number' && !isFinite(value)) throw new Error('non-finite number not allowed in GVP JSON');
  return JSON.stringify(value);
}

// Instrumentation seam (test-only by default): called with the canonical bytes immediately before the
// digest. Lets a conformance test COUNT hash invocations and assert that refusal paths (non-finite,
// depth, bad member set) reach the digest 0 times and the green/tamper paths exactly 1 (the
// hash-invocation-count instrument; see tools/check-hash-count.mjs). Default no-op; never set in
// production paths. A refusal that happens after this point would be a bug this seam can catch.
export const hooks = { beforeDigest: null };

// The fixed-point rule sets this implementation hashes under (spec §2.1.1). /1 is frozen; /2 is /1
// with dataVintage pinned to ISO 8601 reduced precision (§2.1.3).
export const FIXED_POINT_RULES = Object.freeze(['GVP-FixedPoint/1', 'GVP-FixedPoint/2']);
const FIXED_POINT_MEMBERS = Object.freeze(['endpoint', 'inputs', 'result', 'method', 'dataVintage']);
export const VINTAGE_RE = /^[0-9]{4}(-[0-9]{2}(-[0-9]{2})?)?$/;

// GVP-FixedPoint/2 dataVintage: matches VINTAGE_RE AND is a real calendar date at the stated
// precision (spec §2.1.3). "2026-13" and "2026-02-30" match the grammar and are still refused.
export function isConformantVintage(v) {
  if (typeof v !== 'string' || !VINTAGE_RE.test(v)) return false;
  const [y, m, d] = v.split('-').map(Number);
  if (y < 1 || y > 9999) return false;
  if (m !== undefined && (m < 1 || m > 12)) return false;
  if (d !== undefined) {
    const dim = new Date(Date.UTC(y, m, 0)).getUTCDate(); // day 0 of next month = last day of m
    if (d < 1 || d > dim) return false;
  }
  return true;
}

// Refuse a fixed point that is not valid under GVP-FixedPoint/2: exactly the five §2.1 members, and a
// dataVintage that is a real ISO 8601 calendar date at reduced precision (§2.1.3). Returns fp.
export function assertFixedPoint2(fp) {
  if (fp === null || typeof fp !== 'object' || Array.isArray(fp)) {
    throw new TypeError('GVP-FixedPoint/2: fixed point must be a JSON object');
  }
  const missing = FIXED_POINT_MEMBERS.filter(k => !(k in fp));
  if (missing.length) throw new TypeError(`GVP-FixedPoint/2: fixed point missing required member(s): ${missing.join(', ')} (spec §2.1: all five are required)`);
  const extra = Object.keys(fp).filter(k => !FIXED_POINT_MEMBERS.includes(k));
  if (extra.length) throw new TypeError(`GVP-FixedPoint/2: fixed point has non-spec member(s): ${extra.join(', ')} (spec §2.1: the member set is closed)`);
  const v = fp.dataVintage;
  if (typeof v !== 'string' || !VINTAGE_RE.test(v)) {
    throw new TypeError(`GVP-FixedPoint/2: dataVintage must be YYYY, YYYY-MM or YYYY-MM-DD (spec §2.1.3), got ${typeof v === 'string' ? JSON.stringify(v) : typeof v}`);
  }
  if (!isConformantVintage(v)) {
    throw new TypeError(`GVP-FixedPoint/2: dataVintage must be a real calendar date at its precision (spec §2.1.3), got ${JSON.stringify(v)}`);
  }
  return fp;
}

// GVP response hash (§Hashing): sha256 over the canonical JSON of the fixed point
// {endpoint, inputs, result, method, dataVintage}. Prefixed "sha256:".
// rule (spec §2.1.1): 'GVP-FixedPoint/1' (default; hashes any JSON value, unchanged) or
// 'GVP-FixedPoint/2' (assertFixedPoint2 refuses first). Any other rule is refused, never hashed.
export function gvpHash(fixedPoint, { rule = 'GVP-FixedPoint/1' } = {}) {
  if (!FIXED_POINT_RULES.includes(rule)) {
    throw new TypeError(`unsupported fixed-point rule set: ${JSON.stringify(String(rule))} (supported: ${FIXED_POINT_RULES.join(', ')})`);
  }
  if (rule === 'GVP-FixedPoint/2') assertFixedPoint2(fixedPoint);
  const canonical = canonicalize(fixedPoint);   // every refusal throws here, before any digest
  if (hooks.beforeDigest) hooks.beforeDigest(canonical);
  return 'sha256:' + createHash('sha256').update(canonical, 'utf8').digest('hex');
}
