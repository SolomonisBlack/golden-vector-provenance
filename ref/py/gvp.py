"""GVP reference implementation (Python) — canonicalization + hash.

Produces byte-identical output to the JavaScript reference (ref/js/gvp.mjs), so a receipt hashed by
either side re-derives the same responseHash. Canonicalization is RFC 8785 (JCS); see spec §2.2.

Canonicalization (normative):
  - object keys sorted by code point (== UTF-16 code unit for the ASCII keys GVP uses), no whitespace
  - arrays preserve order
  - strings: JSON string escaping, non-ASCII emitted raw as UTF-8 (NOT \\u-escaped)  -> ensure_ascii=False
  - numbers: ECMAScript Number->String (integers carry no decimal point; no '+'; no trailing zeros)
  - booleans/null: true|false|null
  - anything else is not a JSON value and raises TypeError "unsupported type in GVP JSON" at any depth
    (datetime, set, tuple, Decimal, bytes, functions, and dict/list subclasses: the Python analogue of the
    JS reference refusing Date/Map/class instances; spec §2.1 types inputs/result as <JSON>)
"""
import calendar
import json
import hashlib
import re
from decimal import Decimal

MAX_DEPTH = 100

# The fixed-point rule sets this implementation hashes under (spec §2.1.1). /1 is frozen; /2 is /1
# with dataVintage pinned to ISO 8601 reduced precision (§2.1.3).
FIXED_POINT_RULES = ("GVP-FixedPoint/1", "GVP-FixedPoint/2")
_FIXED_POINT_MEMBERS = ("endpoint", "inputs", "result", "method", "dataVintage")
VINTAGE_GRAMMAR = r"^[0-9]{4}(-[0-9]{2}(-[0-9]{2})?)?$"
# fullmatch, not match: Python's $ also matches before a trailing newline ("2026" + newline).
_VINTAGE_RE = re.compile(r"[0-9]{4}(-[0-9]{2}(-[0-9]{2})?)?")


def _num(v):
    """Serialize a JSON number byte-identically to ECMAScript Number::toString (JS JSON.stringify /
    RFC 8785 JCS). Handles the full double range, not just the financial value domain: integers with
    no decimal point, the -6<n<=0 and n>21 exponential thresholds, unpadded signed exponents, -0 -> 0.
    All values are formatted through float(), so an int outside +-2^53 rounds the way JS parsing does."""
    if isinstance(v, bool):  # bool subclasses int — handle first
        return "true" if v else "false"
    try:
        x = float(v)
    except OverflowError:  # e.g. 10**400: no IEEE 754 double exists, so it is not I-JSON (RFC 7493)
        raise TypeError("unsupported type in GVP JSON: integer with no IEEE 754 double (not I-JSON, RFC 7493)")
    if x != x or x in (float("inf"), float("-inf")):
        raise ValueError("non-finite number not allowed in GVP JSON")
    if x == 0.0:
        return "0"                       # covers -0.0 (ECMAScript: "0")
    neg = x < 0
    ax = -x if neg else x
    # repr() is the shortest round-tripping decimal (same digits JS's Grisu/Ryu emit); decompose it.
    _, digits, exp = Decimal(repr(ax)).as_tuple()
    mant = int("".join(map(str, digits)))
    while mant != 0 and mant % 10 == 0:  # strip trailing zeros -> shortest significand s
        mant //= 10
        exp += 1
    s = str(mant)
    k = len(s)
    n = exp + k                          # value = s x 10^(n-k); n = digits left of the point
    if k <= n <= 21:
        out = s + "0" * (n - k)          # integer form, no decimal point
    elif 0 < n <= 21:
        out = s[:n] + "." + s[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + s
    else:                                # exponential: n>21 or n<=-6
        e = n - 1
        out = (s if k == 1 else s[0] + "." + s[1:]) + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return ("-" + out) if neg else out


def _str(s):
    # Matches JS JSON.stringify string escaping: escapes ", \\ and control chars; keeps non-ASCII raw.
    return json.dumps(s, ensure_ascii=False, separators=(",", ":"))


def _json_str(s):
    # A canonical string or member name: refuse a lone surrogate (not I-JSON, RFC 7493 §2.1), as the JS
    # reference does. Python cannot encode one as UTF-8; before this check the hash step raised a bare
    # UnicodeEncodeError.
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        raise TypeError("unsupported type in GVP JSON: string with a lone surrogate (not I-JSON, RFC 7493 §2.1)")
    return _str(s)


def _utf16_key(k):
    # RFC 8785 §3.2.3 sorts member names by UTF-16 code units. Big-endian UTF-16 bytes compare in exactly
    # that order (each unit is two bytes, most significant first; a proper prefix sorts first in both).
    # Code-point order differs for astral characters: U+1F600 (D83D DE00) sorts before U+FF5E here.
    return k.encode("utf-16-be")


def canonicalize(value, depth=0):
    if depth > MAX_DEPTH:
        raise ValueError("input nesting too deep")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _num(value)
    if isinstance(value, str):
        return _json_str(value)
    if type(value) is list:  # exact type: a list subclass is not a JSON value (JS: class instance)
        return "[" + ",".join(canonicalize(v, depth + 1) for v in value) + "]"
    if type(value) is dict:  # exact type: OrderedDict and other dict subclasses are refused below
        for k in value:  # JSON member names are strings; {1: 2} used to emit the non-JSON {1:2}
            if not isinstance(k, str):
                raise TypeError("unsupported type in GVP JSON: non-string object key %s (%s)"
                                % (repr(k)[:40], type(k).__name__))
        names = {k: _json_str(k) for k in value}  # refuses a lone surrogate before sorting
        keys = sorted(value, key=_utf16_key)
        return "{" + ",".join(names[k] + ":" + canonicalize(value[k], depth + 1) for k in keys) + "}"
    raise TypeError("unsupported type in GVP JSON: %r" % type(value))


def is_conformant_vintage(v):
    """GVP-FixedPoint/2 dataVintage: matches VINTAGE_GRAMMAR AND is a real calendar date at the stated
    precision (spec §2.1.3). "2026-13" and "2026-02-30" match the grammar and are still refused."""
    if not isinstance(v, str) or not _VINTAGE_RE.fullmatch(v):
        return False
    parts = [int(p) for p in v.split("-")]
    y = parts[0]
    if y < 1 or y > 9999:
        return False
    if len(parts) > 1 and not 1 <= parts[1] <= 12:
        return False
    if len(parts) > 2 and not 1 <= parts[2] <= calendar.monthrange(y, parts[1])[1]:
        return False
    return True


def assert_fixed_point_2(fp):
    """Refuse a fixed point that is not valid under GVP-FixedPoint/2: exactly the five §2.1 members,
    string endpoint and method, and a dataVintage that is a real ISO 8601 calendar date at reduced
    precision (§2.1.3). Returns fp."""
    if not isinstance(fp, dict):
        raise ValueError("GVP-FixedPoint/2: fixed point must be a JSON object")
    missing = [k for k in _FIXED_POINT_MEMBERS if k not in fp]
    if missing:
        raise ValueError("GVP-FixedPoint/2: fixed point missing required member(s): %s "
                         "(spec §2.1: all five are required)" % ", ".join(missing))
    extra = [k for k in fp if k not in _FIXED_POINT_MEMBERS]
    if extra:
        raise ValueError("GVP-FixedPoint/2: fixed point has non-spec member(s): %s "
                         "(spec §2.1: the member set is closed)" % ", ".join(map(str, extra)))
    if not isinstance(fp["endpoint"], str):
        raise ValueError("GVP-FixedPoint/2: endpoint must be a string (spec §2.1)")
    if not isinstance(fp["method"], str):
        raise ValueError("GVP-FixedPoint/2: method must be a string (spec §2.1)")
    v = fp["dataVintage"]
    if not isinstance(v, str) or not _VINTAGE_RE.fullmatch(v):
        got = _str(v) if isinstance(v, str) else type(v).__name__
        raise ValueError("GVP-FixedPoint/2: dataVintage must be YYYY, YYYY-MM or YYYY-MM-DD "
                         "(spec §2.1.3), got %s" % got)
    if not is_conformant_vintage(v):
        raise ValueError("GVP-FixedPoint/2: dataVintage must be a real calendar date at its precision "
                         "(spec §2.1.3), got %s" % _str(v))
    return fp


def gvp_hash(fixed_point, rule="GVP-FixedPoint/1"):
    """rule (spec §2.1.1): "GVP-FixedPoint/1" (default; hashes any JSON value, unchanged) or
    "GVP-FixedPoint/2" (assert_fixed_point_2 refuses first). Any other rule is refused, never hashed.
    rule=None is refused here, while the JS reference treats a positional null as "no options" (/1)."""
    if rule not in FIXED_POINT_RULES:
        raise ValueError("unsupported fixed-point rule set: %s (supported: %s)"
                         % (_str(str(rule)), ", ".join(FIXED_POINT_RULES)))
    if rule == "GVP-FixedPoint/2":
        assert_fixed_point_2(fixed_point)
    canon = canonicalize(fixed_point)
    return "sha256:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()


if __name__ == "__main__":
    import sys
    # Read a vectors file {name, fixedPoint, expectedHash?}[] on argv[1]; print each computed hash,
    # and if expectedHash is present, assert agreement (exit 1 on any mismatch).
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8") as fh:
        vectors = json.load(fh)
    failures = 0
    for v in vectors:
        got = gvp_hash(v["fixedPoint"])
        exp = v.get("expectedHash")
        status = "OK" if (exp is None or got == exp) else "MISMATCH"
        if status == "MISMATCH":
            failures += 1
        print("%-28s %s  %s" % (v["name"], status, got))
    print("\n%d vectors, %d mismatches" % (len(vectors), failures))
    sys.exit(1 if failures else 0)
