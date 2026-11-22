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
//   - anything else is not a JSON value (spec §2.1 types inputs/result as <JSON>) and is refused at any
//     depth: undefined (including a sparse-array hole), function, symbol, bigint, a string or member name
//     with a lone surrogate (not I-JSON, RFC 7493 §2.1, which RFC 8785 requires of its input), and any
//     object that is not a plain object (Date, Map, Set, typed arrays, boxed primitives, class
//     instances, Object.create(proto)). Hashing them would bind bytes no wire body carries
//     (Date -> {}, [undefined] -> []). ref/py/gvp.py refuses the same set with the same message prefix.
//   - a plain object is one whose prototype is null or a ROOT prototype (one whose own prototype is
//     null): Object.prototype of this realm or of another one (vm context, iframe), so a cross-realm
//     plain object hashes exactly like its JSON round trip. Cross-realm arrays pass Array.isArray.
//   - an object or array with a toJSON method (own, non-enumerable, or on a root prototype) is refused:
//     JSON.stringify would send what toJSON returns while this hashes the own keys.
const LONE_SURROGATE = /\p{Cs}/u;   // with the u flag, a well-formed pair is one code point and does not match
function jsonString(s) {
  if (LONE_SURROGATE.test(s)) throw new TypeError('unsupported type in GVP JSON: string with a lone surrogate (not I-JSON, RFC 7493 §2.1)');
  return JSON.stringify(s);
}
function refuseToJSON(value) {
  if (typeof value.toJSON === 'function') {
    throw new TypeError('toJSON method not allowed in GVP JSON: JSON.stringify would send different bytes than are hashed');
  }
}
export function canonicalize(value, depth = 0) {
  if (depth > MAX_DEPTH) throw new Error('input nesting too deep');
  // Array.from, not map: map skips holes, so [1, , 2] used to emit the non-JSON bytes [1,,2].
  if (Array.isArray(value)) {
    refuseToJSON(value);
    return '[' + Array.from(value, v => canonicalize(v, depth + 1)).join(',') + ']';
  }
  if (value && typeof value === 'object') {
    const proto = Object.getPrototypeOf(value);
    if (proto !== null && Object.getPrototypeOf(proto) !== null) {
      const ctor = Object.getOwnPropertyDescriptor(proto, 'constructor');
      const name = ctor && typeof ctor.value === 'function' && ctor.value.name ? ctor.value.name : 'object with a non-plain prototype';
      throw new TypeError(`unsupported object in GVP JSON: ${name} (only plain objects and arrays are JSON values)`);
    }
    refuseToJSON(value);   // after the prototype check, so a Date still reports "Date"
    return '{' + Object.keys(value).sort()
      .map(k => jsonString(k) + ':' + canonicalize(value[k], depth + 1)).join(',') + '}';
  }
  if (typeof value === 'number' && !isFinite(value)) throw new Error('non-finite number not allowed in GVP JSON');
  if (typeof value === 'string') return jsonString(value);
  if (value !== null && typeof value !== 'number' && typeof value !== 'boolean') {
    throw new TypeError(`unsupported type in GVP JSON: ${typeof value}`);
  }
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
    // Date.UTC maps years 0-99 to 1900-1999. Not a bug here: y >= 1, and y and 1900 + y have the same
    // leap pattern for y in 1-99 (no century year in either range), pinned by the JS/Python
    // differential test (0004-02-29, 0001-02-29). Do not "fix" it with setUTCFullYear.
    const dim = new Date(Date.UTC(y, m, 0)).getUTCDate(); // day 0 of next month = last day of m
    if (d < 1 || d > dim) return false;
  }
  return true;
}

// INTERNAL (exported only for middleware/index.mjs; not part of the package API, not re-exported from
// index.mjs). The §2.1 member-set comparison, shared by assertFixedPoint2 and the middleware's
// assertFixedPoint. Own enumerable keys only (Object.keys): that is the set canonicalize hashes, so an
// inherited or non-enumerable dataVintage is reported missing instead of passing the check and not
// being hashed. Both callers check for an object first; the guard here is for any other caller.
export function fixedPointMembers(fp) {
  if (fp === null || typeof fp !== 'object' || Array.isArray(fp)) {
    throw new TypeError('GVP-FixedPoint/2: fixed point must be a JSON object');
  }
  const keys = Object.keys(fp);
  return {
    missing: FIXED_POINT_MEMBERS.filter(k => !keys.includes(k)),
    extra: keys.filter(k => !FIXED_POINT_MEMBERS.includes(k)),
  };
}

// Refuse a fixed point that is not valid under GVP-FixedPoint/2: exactly the five §2.1 members, none
// undefined, string endpoint and method, and a dataVintage that is a real ISO 8601 calendar date at
// reduced precision (§2.1.3). Returns fp.
export function assertFixedPoint2(fp) {
  if (fp === null || typeof fp !== 'object' || Array.isArray(fp)) {
    throw new TypeError('GVP-FixedPoint/2: fixed point must be a JSON object');
  }
  const { missing, extra } = fixedPointMembers(fp);
  if (missing.length) throw new TypeError(`GVP-FixedPoint/2: fixed point missing required member(s): ${missing.join(', ')} (spec §2.1: all five are required)`);
  if (extra.length) throw new TypeError(`GVP-FixedPoint/2: fixed point has non-spec member(s): ${extra.join(', ')} (spec §2.1: the member set is closed)`);
  // undefined is not JSON. canonicalize refuses it at any depth too; this names the member.
  const undef = FIXED_POINT_MEMBERS.filter(k => fp[k] === undefined);
  if (undef.length) throw new TypeError(`GVP-FixedPoint/2: fixed point member(s) with an undefined value: ${undef.join(', ')} (not JSON)`);
  if (typeof fp.endpoint !== 'string') throw new TypeError('GVP-FixedPoint/2: endpoint must be a string (spec §2.1)');
  if (typeof fp.method !== 'string') throw new TypeError('GVP-FixedPoint/2: method must be a string (spec §2.1)');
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
// The second argument is { rule } or the rule string itself (as Python's gvp_hash(fp, rule)). An object
// with any other key is refused rather than ignored. null/undefined, and the number or boolean that
// arr.map(gvpHash) passes as an index, mean the default.
export function gvpHash(fixedPoint, opts) {
  let rule = 'GVP-FixedPoint/1';
  if (typeof opts === 'string') rule = opts;
  else if (opts !== null && typeof opts === 'object') {
    const unknown = Object.keys(opts).filter(k => k !== 'rule');
    if (unknown.length) {
      throw new TypeError(`unsupported fixed-point rule set: unknown option(s) ${unknown.map(k => JSON.stringify(k)).join(', ')} (the only option is rule)`);
    }
    if (opts.rule !== undefined) rule = opts.rule;
  }
  if (!FIXED_POINT_RULES.includes(rule)) {
    throw new TypeError(`unsupported fixed-point rule set: ${JSON.stringify(String(rule))} (supported: ${FIXED_POINT_RULES.join(', ')})`);
  }
  if (rule === 'GVP-FixedPoint/2') assertFixedPoint2(fixedPoint);
  const canonical = canonicalize(fixedPoint);   // every refusal throws here, before any digest
  if (hooks.beforeDigest) hooks.beforeDigest(canonical);
  return 'sha256:' + createHash('sha256').update(canonical, 'utf8').digest('hex');
}
