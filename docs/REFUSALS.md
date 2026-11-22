# Refusals: every input the reference implementation refuses before the digest

*Normative for this repository's reference code. Machine-checked by `tools/check-refusal-drift.mjs`
(in `npm test`): the list below and the `throw` sites in `ref/js/gvp.mjs` and `middleware/index.mjs`
must be exact reflections of each other in both directions, and every entry's probe must reach the
digest 0 times. Property filed by goun7 as [issue #2](https://github.com/SolomonisBlack/golden-vector-provenance/issues/2)
(2026-09-18): a list that is prose drifts the moment code changes; a list that is verified as a set
with the code is load-bearing.*

Two directions, both required:

- **List ⇒ code.** Every entry names a `message` that is the literal prefix of a reachable `throw`, and
  a probe input that triggers it with zero digest invocations (the `hooks.beforeDigest` counter).
- **Code ⇒ list.** Every `throw` in the two modules matches exactly one entry. A refusal added in code
  without an entry here fails the check; an entry here without a throw in code fails the check.

The check is negative-self-tested: a fabricated seventh throw with no entry, and an entry with its throw
removed, both make it fail.

```json
[
  { "id": "nesting-too-deep",           "module": "ref/js/gvp.mjs",       "layer": "canonicalizer", "message": "input nesting too deep",                                        "probe": "a fixed point whose result nests 105 levels" },
  { "id": "non-finite-number",          "module": "ref/js/gvp.mjs",       "layer": "canonicalizer", "message": "non-finite number not allowed in GVP JSON",                     "probe": "Infinity or NaN anywhere in the fixed point" },
  { "id": "unsupported-type",           "module": "ref/js/gvp.mjs",       "layer": "canonicalizer", "message": "unsupported type in GVP JSON: ",                                "probe": "undefined at any depth (an object member, an array element, a sparse-array hole), a function, symbol or bigint, or a string or member name with a lone surrogate" },
  { "id": "unsupported-object",         "module": "ref/js/gvp.mjs",       "layer": "canonicalizer", "message": "unsupported object in GVP JSON: ",                              "probe": "a Date, Map, Set, typed array, boxed primitive, class instance or Object.create(proto) anywhere in the fixed point" },
  { "id": "tojson-method",              "module": "ref/js/gvp.mjs",       "layer": "canonicalizer", "message": "toJSON method not allowed in GVP JSON",                         "probe": "an object or array with a toJSON method (own, non-enumerable, or on a root prototype)" },
  { "id": "rule-unsupported",           "module": "ref/js/gvp.mjs",       "layer": "rule-set",      "message": "unsupported fixed-point rule set: ",                            "probe": "gvpHash(fp, { rule: \"GVP-FixedPoint/3\" }), gvpHash(fp, \"GVP-FixedPoint/3\"), or an options key other than rule: gvpHash(fp, { Rule: \"GVP-FixedPoint/2\" })" },
  { "id": "fp2-not-object",             "module": "ref/js/gvp.mjs",       "layer": "rule-set",      "message": "GVP-FixedPoint/2: fixed point must be a JSON object",           "probe": "an array as the fixed point under GVP-FixedPoint/2" },
  { "id": "fp2-missing-member",         "module": "ref/js/gvp.mjs",       "layer": "rule-set",      "message": "GVP-FixedPoint/2: fixed point missing required member(s): ",    "probe": "a fixed point without dataVintage under GVP-FixedPoint/2" },
  { "id": "fp2-extra-member",           "module": "ref/js/gvp.mjs",       "layer": "rule-set",      "message": "GVP-FixedPoint/2: fixed point has non-spec member(s): ",        "probe": "the five members plus one more under GVP-FixedPoint/2" },
  { "id": "fp2-member-undefined",       "module": "ref/js/gvp.mjs",       "layer": "rule-set",      "message": "GVP-FixedPoint/2: fixed point member(s) with an undefined value: ", "probe": "inputs: undefined under GVP-FixedPoint/2" },
  { "id": "fp2-endpoint-not-string",    "module": "ref/js/gvp.mjs",       "layer": "rule-set",      "message": "GVP-FixedPoint/2: endpoint must be a string",                   "probe": "endpoint given as a number under GVP-FixedPoint/2" },
  { "id": "fp2-method-not-string",      "module": "ref/js/gvp.mjs",       "layer": "rule-set",      "message": "GVP-FixedPoint/2: method must be a string",                     "probe": "method given as an object under GVP-FixedPoint/2" },
  { "id": "fp2-vintage-grammar",        "module": "ref/js/gvp.mjs",       "layer": "rule-set",      "message": "GVP-FixedPoint/2: dataVintage must be YYYY, YYYY-MM or YYYY-MM-DD", "probe": "dataVintage \"2026.0\" under GVP-FixedPoint/2" },
  { "id": "fp2-vintage-not-a-date",     "module": "ref/js/gvp.mjs",       "layer": "rule-set",      "message": "GVP-FixedPoint/2: dataVintage must be a real calendar date",    "probe": "dataVintage \"2026-02-30\" under GVP-FixedPoint/2" },
  { "id": "fp-not-object",              "module": "middleware/index.mjs", "layer": "fixed-point",   "message": "fixed point must be a JSON object",                             "probe": "an array or null as the fixed point" },
  { "id": "fp-missing-member",          "module": "middleware/index.mjs", "layer": "fixed-point",   "message": "fixed point missing required member(s): ",                      "probe": "a fixed point without dataVintage" },
  { "id": "fp-extra-member",            "module": "middleware/index.mjs", "layer": "fixed-point",   "message": "fixed point has non-spec member(s): ",                          "probe": "the five members plus one more" },
  { "id": "fp-endpoint-not-string",     "module": "middleware/index.mjs", "layer": "fixed-point",   "message": "fixed point: endpoint must be a string",                        "probe": "endpoint given as a number" },
  { "id": "fp-method-not-string",       "module": "middleware/index.mjs", "layer": "fixed-point",   "message": "fixed point: method must be a string",                          "probe": "method given as an object" },
  { "id": "fp-datavintage-not-string",  "module": "middleware/index.mjs", "layer": "fixed-point",   "message": "fixed point: dataVintage must be a string",                     "probe": "dataVintage given as a number" },
  { "id": "carriage-unknown",           "module": "middleware/index.mjs", "layer": "carriage",      "message": "resultCarriage must be \"member\" or \"body\", got ",           "probe": "resultCarriage: \"weird\"" },
  { "id": "recover-body-not-object",    "module": "middleware/index.mjs", "layer": "recovery",      "message": "recoverResult: body must be a JSON object",                     "probe": "recoverResult on an array" },
  { "id": "recover-member-no-result",   "module": "middleware/index.mjs", "layer": "recovery",      "message": "recoverResult: \"member\" carriage declared but the body has no result member", "probe": "\"member\" carriage on a root-level body" },
  { "id": "attach-body-not-object",     "module": "middleware/index.mjs", "layer": "attach",        "message": "attachProvenance: response body must be a JSON object",         "probe": "attachProvenance on an array body" },
  { "id": "attach-body-carriage-mismatch","module": "middleware/index.mjs","layer": "attach",       "message": "attachProvenance: under \"body\" carriage the fixed point result must equal the body minus extensions", "probe": "\"body\" carriage where the body's answer differs from the fixed point's result" },
  { "id": "express-not-function",       "module": "middleware/index.mjs", "layer": "configuration", "message": "expressProvenance(buildFixedPoint): buildFixedPoint must be a function", "probe": "expressProvenance('nope')" },
  { "id": "hono-not-function",          "module": "middleware/index.mjs", "layer": "configuration", "message": "honoProvenance(buildFixedPoint): buildFixedPoint must be a function",    "probe": "honoProvenance(123)" }
]
```

Layers: `canonicalizer` and `fixed-point` refuse the bytes that would be hashed; `rule-set` refuses an
unknown rule set, or a fixed point that breaks the rule set it is hashed under (`gvpHash(fp, { rule })`,
spec §2.1.1 and §2.1.3); `carriage`, `recovery`
and `attach` refuse a wire shape before any hash is issued or recovered; `configuration` refuses a
misuse of the API at setup. All twenty-seven reach the digest 0 times.

Both member checks (`fp2-missing-member`, `fp2-extra-member`, `fp-missing-member`, `fp-extra-member`)
compare own enumerable keys (`Object.keys`), the same set `canonicalize` hashes: an inherited or
non-enumerable `dataVintage` counts as missing.

`unsupported-type` and `unsupported-object` apply under every rule set, because a value that is not
JSON (spec §2.1 types `inputs` and `result` as `<JSON>`) has no wire form the hash could be checked
against. A plain JSON object is one whose prototype is `null` or a root prototype (a prototype whose own
prototype is `null`): `Object.prototype` of this realm or of another one, so an object built in a `vm`
context or an iframe hashes exactly like its JSON round trip. A class instance is refused even when it
holds only own data fields. An object or array with a `toJSON` method is refused (`tojson-method`):
`JSON.stringify` would send what `toJSON` returns, not the own keys that are hashed. A lone surrogate in
a string or member name is refused because RFC 8785 §3.1 requires I-JSON input (RFC 7493 §2.1). I-JSON
also excludes Unicode noncharacters (such as U+FFFE, U+FFFF, U+FDD0); those are not checked, and they
hash identically in the JS and Python references.

`ref/py/gvp.py` raises `TypeError` with the same `unsupported type in GVP JSON` prefix for the Python
equivalents: `dict`/`list` subclasses, datetime, set, tuple, Decimal, bytes, functions, a non-string
dict key (`{1: 2}`, `{None: 1}`), a lone surrogate, and an integer with no IEEE 754 double
(`10**400`). A Python `dict` has no `toJSON`-style hook (`json.dumps` has none for `dict`, and dict
subclasses are already refused), so `tojson-method` has no Python mirror. `tools/check-refusal-drift.mjs` scans the two JS modules only; the Python refusals are
pinned by `tools/check-fixedpoint-2.py`.
