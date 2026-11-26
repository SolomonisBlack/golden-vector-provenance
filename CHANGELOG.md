# Changelog

## 0.14.1, 2026-11-26
**Version note:** a patch. Only `gvp-audit` changed; `canonicalize`, `gvpHash`, the spec and the vectors
are byte-identical to 0.14.0.

### Fixed (gvp-audit)
- **A lone surrogate in a string or member name is an I-JSON finding** (`kind: "i-json"`,
  `rule: "lone-surrogate"`, with a path) and the route verdict is `format-violation`. Before, one sample
  said `no-closure-violation-found` and two samples said `unknown` with an `analysis-error`.
- **Format findings of every sample count**, not only the first: a bad second or third sample (lone
  surrogate, big integer, duplicate keys, depth, or not JSON) behind a clean first one is now
  `format-violation`. `--strict` exits 1 on these routes.
- **Declared `inputs` or `endpoint` with a lone surrogate** give `unverifiable` with a reason that points
  at `<route>.meta.json`, instead of "canonicalization rejected the fixed point".

## 0.14.0, 2026-11-22
**Version note:** a minor bump (0.14.0), not a patch. `canonicalize` and `gvpHash`
now throw on inputs 0.13.0 hashed (class instances, Date/Map, nested `undefined`, sparse arrays,
functions, symbols, lone surrogates; in Python, dict/list subclasses, non-string keys, `10**400`), and
Python's key order changed for astral-plane member names. No valid `/1` hash changes.

### Added
- **`gvpHash(fp, { rule })` enforces the rule set it hashes under.** `rule` is `"GVP-FixedPoint/1"`
  (the default; output and behaviour unchanged byte for byte) or `"GVP-FixedPoint/2"`, which first runs
  the new `assertFixedPoint2(fp)`: exactly the five §2.1 members, and a `dataVintage` that matches
  `^[0-9]{4}(-[0-9]{2}(-[0-9]{2})?)?$` and is a real calendar date at that precision (§2.1.3). Any other
  `rule` throws `unsupported fixed-point rule set` (§2.1.1). Before this, the public API hashed
  `"2026.0"` without complaint and the only vintage check lived in `tools/gen-vectors-v2.mjs`.
- `isConformantVintage(v)`, `assertFixedPoint2(fp)`, `VINTAGE_RE` and `FIXED_POINT_RULES` are exported
  from `ref/js/gvp.mjs` and the package root. `tools/gen-vectors-v2.mjs` now imports the one copy
  (regenerated `vectors/expected-v2.json` is byte-identical).
- Python reference: `gvp_hash(fp, rule=...)`, `assert_fixed_point_2`, `is_conformant_vintage`, with the
  same refusals (raised as `ValueError`).
- Tests: `tools/check-fixedpoint-2.mjs` now checks the rule option: every valid `/2` vector hashes
  identically under `/2`, every reject-set vintage and calendar-invalid date (`2026-02-30`, `2026-13`)
  throws under `/2` with zero digests and still hashes under `/1`, and the `/1` vectors are unchanged. It
  also runs the new `tools/check-fixedpoint-2.py` against the Python reference, and prints SKIP if no
  Python interpreter is found. The new refusals are listed in `docs/REFUSALS.md` (now 27, counting the review fixes below).
- Review fixes to the above, before release:
  - The member check (`/2` and the middleware's `assertFixedPoint`, now one shared
    `fixedPointMembers` helper in `ref/js/gvp.mjs`) uses own enumerable keys, the set `canonicalize`
    hashes. An inherited or non-enumerable `dataVintage` used to pass `"dataVintage" in fp` and then
    hash only four members; it is now refused as missing.
  - The second argument may be the rule string itself: `gvpHash(fp, "GVP-FixedPoint/2")` was silently
    hashed under `/1`, and now matches Python's `gvp_hash(fp, "GVP-FixedPoint/2")`. An options object
    with any key other than `rule` (for example `{ Rule }` or `{ fixedPointVersion }`) throws
    `unsupported fixed-point rule set`. `null` is tolerated (it threw a TypeError before), and
    `null`, `undefined` and the index `arr.map(gvpHash)` passes all mean the default `/1`.
  - `/2` refuses a top-level member whose value is `undefined` (JS) by name, and a non-string
    `endpoint` or `method` (spec §2.1), in JS and Python with the same messages.
  - **`canonicalize` refuses non-JSON values at any depth, under every rule set (JS).** In 0.13.0 and
    before, a nested `undefined` hashed as the bytes `{"a":undefined}`, `[undefined]` hashed the same
    as `[]`, `[1, undefined, 2]` and the sparse `[1, , 2]` both emitted `[1,,2]`, functions and symbols
    hashed as nothing, and a `Date` or `Map` hashed as `{}` (its `toJSON` ignored), so the hash could
    not be checked against any wire body. Now `undefined` (including a sparse-array hole), functions,
    symbols and bigint throw `unsupported type in GVP JSON: <type>`, and any object whose prototype is
    not `Object.prototype` or `null` (Date, Map, Set, typed arrays, boxed primitives, class instances,
    even ones holding only own data fields) throws `unsupported object in GVP JSON: <constructor>`.
    No valid `/1` hash changes: JSON has none of these values, and every vector re-derives unchanged.
  - Python parity: `ref/py/gvp.py` already raised `TypeError: unsupported type in GVP JSON` for
    datetime, set, tuple, Decimal, bytes and functions. It now also refuses `dict` and `list`
    subclasses (such as `OrderedDict`), the analogue of a JS class instance.
  - **Middleware callers:** `provenanceBlock` and `attachProvenance` now throw on such a fixed point
    instead of issuing a block over bytes no wire body carries. The Express and Hono adapters catch
    the throw and serve the response without the provenance block, as they do for every other
    refusal (`middleware/index.mjs`, "provenance must never break serving").
  - Third review: plain objects and arrays from another realm (a `vm` context, an iframe) are accepted
    again and hash exactly like their JSON round trip (01b3861 had refused them; 0.13.0 accepted them).
    The rule is now "prototype is `null` or a root prototype"; Date, Map, class instances and
    `Object.create({ a: 1 })` are still refused, in any realm. A string or member name with a lone
    surrogate is refused in JS and Python (`unsupported type in GVP JSON: string with a lone
    surrogate`), because RFC 8785 requires I-JSON input (RFC 7493 §2.1). JS used to hash it as an
    escaped `\ud800`; Python raised a bare `UnicodeEncodeError`.
  - **Python key order fixed (`ref/py/gvp.py`).** Member names are sorted by UTF-16 code units, as
    RFC 8785 §3.2.3 requires and the JS reference already did. Python sorted by code point, so
    `{"😀": 1, "～": 2, "a": 3}` canonicalized as `{"a":3,"～":2,"😀":1}` instead of
    `{"a":3,"😀":1,"～":2}`. Only objects with member names above U+FFFF next to names in
    U+E000-U+FFFF are affected; none of the published vectors has one. New vector
    `vectors/canonicalization-utf16.json` pins it and is checked by `tools/check-js.mjs`,
    `tools/check-jcs.mjs` (against the independent RFC 8785 library) and `tools/check-fixedpoint-2.py`.
    It is a separate file on purpose: `vectors/canonicalization.json` is the input to
    `tools/gen-vectors.mjs` (the frozen `vectors/expected.json`), `gen-vectors-v2.mjs` and the three
    `gen-attestation*.mjs` generators, so a new entry there would change those fixtures on the next run.
  - Python: a non-string dict key (`{1: 2}`, `{None: 1}`, `{True: 1}`) used to hash as the non-JSON
    `{1:2}` / `{null:1}` / `{true:1}`, and mixed key types raised a bare `'<' not supported`. All now
    raise `unsupported type in GVP JSON: non-string object key`; `str` subclasses are still keys. An
    integer with no IEEE 754 double (`10**400`) raises the same named error instead of `OverflowError`.
  - The Hono adapter recorded nothing when provenance was refused; it now calls `c.set('gvpError', ...)`,
    matching Express's `res.locals.gvpError`, and still serves the response untouched.
  - Fourth review: an object or array with a `toJSON` method (own, non-enumerable, or on a root
    prototype) is refused with `toJSON method not allowed in GVP JSON`, because `JSON.stringify` would
    send what `toJSON` returns (`{"lie":1}`) while the hash covered the own keys (`{"x":1}`). No
    Python mirror: a `dict` has no such hook. `docs/REFUSALS.md` now lists 27 and notes that I-JSON
    noncharacters are not checked (they hash identically in JS and Python).
  - `tools/check-jcs.mjs` writes its NUL and U+001F probe characters as escapes, so git treats the file
    as text; the probe is unchanged. `spec/gvp-0.2.md` §8 names `vectors/canonicalization-utf16.json`.
  - `docs/REFUSALS.md` lists `unsupported-type` and `unsupported-object` (26 at that point). The README notes
    that Python refuses `rule=None` while JS treats a positional `null` as "no options".
  - Tests: the leap-century pair (`2000-02-29` accepted, `1900-02-29` refused) in both languages, and
    the Python half of `tools/check-fixedpoint-2.mjs` now FAILs instead of SKIPs when `CI` is set and
    no interpreter is found.
- Note: `empty-containers-and-key-order` in `vectors/expected-v2.json` carries `zzz`/`aaa` to test key
  ordering. `vectors/canonicalization.json` marks it as canonicalizer-only, so `/2` refuses it (extra
  members). The gate pins that refusal by name.

### Docs
- **Regulatory documents corrected (2026-11-18), no version bump, no code or spec change.**
  `docs/REGULATORY-BRIDGE.md` and `docs/COMPLIANCE-MEMO-ART50-ART12.md` said the high-risk logging
  obligations of Regulation (EU) 2024/1689 applied from August 2026. That was wrong. Under Article 113
  as amended by Regulation (EU) 2026/1744, Articles 12, 19 and 26 apply from 2 December 2027 (Annex
  III systems) and 2 August 2028 (Annex I systems). Both files now carry a dated correction note.
- The legal basis for the 2 December 2026 date for Article 50(2) is now cited as Article 111(4),
  inserted by Regulation (EU) 2026/1744, not a provisional agreement.
- Mapping wording narrowed in both files and in the README's two regulatory lines: the documents now
  say which provisions a receipt relates to and that it is kept alongside logs. Removed: the
  statements about what ISO/IEC 42001 requires and what insurers ask for (neither was confirmed), and
  the statement that no comparable format exists for computed outputs (not sourced). The memo keeps
  its file name and has a new title.
- Each changed legal sentence was checked against the official texts: EUR-Lex for Regulation (EU) 2024/1689, Regulation (EU) 2026/1744 and Regulation (EU) 2016/679, and NIST AI 100-1 for the NIST framework. Not legal advice.
- The 0.8.0-era entry below that describes the memo no longer repeats the withdrawn wording and
  points to this entry.

## 0.13.0, 2026-11-18
**Every receipt rebuildable from the receipt plus the spec; no hash change, no signed-bytes change.**
Answers @giskard09 on x402-foundation/x402#2887, who verified a paid receipt end to end and had to
assume how the receipt maps onto the signed payload.

- **Spec §6.4 (new, normative):** one source per payload member: `issuer` = `issuer.service`,
  `agentId` = `onChainAnchor.agentId` (JSON null when the anchor is null or absent), `issuedAt` as the
  exact string, `payloadVersion` from `signature.payloadVersion` (absent = /1), `fixedPointVersion` from
  the receipt with no default under /2 and /3, `alg` from `signature.alg` under /3. Wrong type or a
  missing required member = `contradicted`. `signature.signed` is informational; the table is the authority.
- **Spec §6:** the /2 and /3 shapes no longer print `"GVP-FixedPoint/1"` as a literal; the member is
  whichever rule set the receipt declares. §2.1.1 reworded to match: no default at L2.
- **Spec §5:** a coverage table (signed / hash-bound / unbound). `recheckUrl` is an informational POST
  helper; `onChainAnchor.registry` and `chain` are not signed and come from the verifier's own context.
- **Spec §6.2:** the key list's `issuer` equals the signed `issuer` (a label; location decides).
- **Spec §7:** the revocation list lives at `/.well-known/gvp-revocations.json` on the origin the
  verifier paid, is signed by a key in that origin's key list and checked key-first, may be empty, and
  may carry `{"kind": "reportHash"}` entries (any other `kind`, null included, makes the list malformed).
  Outcomes: `not-revoked` / `revoked` / `unverifiable`; a list that is unsigned or does not verify
  never reads as `not-revoked`. Schema note: a 0.12.0 schema validator rejects a list that carries a
  `reportHash` entry; validate with the 0.13.0 schema.
- **References:** `receiptPayload`, `receiptPayloadMembers`, `verifyReceipt`, `revocationListPayload`,
  `verifyRevocationList`, `revocationStatus` (JS, exported from the package root) and `receipt_payload`,
  `verify_receipt`, `revocation_status` (Python).
- **Vectors:** `vectors/receipt.json` (exported as `golden-vector-provenance/vectors/receipt`): 27 full
  receipts (/1, /2 with FixedPoint/1 and /2, null and absent anchor, /3 Ed25519 and ML-DSA-65,
  integrity-only, unbound members that still verify, a hash-bound change, 13 negatives) including the
  live x402toll.com receipt from #2887 against its published key list, plus 8 revocation cases.
- **Tools:** `tools/spec-only-verify.mjs` verifies receipts from the spec text alone (node:crypto plus
  the independent `canonicalize` package, nothing from `ref/`); also a CLI:
  `node tools/spec-only-verify.mjs --receipt r.json --keys gvp-keys.json [--revocations list.json]`
  (outside this repo, `npm i canonicalize` first).
  Both it and `tools/check-receipt-payload.mjs` run in `npm test`.
- **Schemas:** receipt field descriptions say which members are sources of signed members;
  revocation-list schema accepts `reportHash` entries and documents the location.
- `vectors/canonicalization.json`: `empty-containers-and-key-order` is marked a canonicalizer-only
  probe (its `zzz`/`aaa` members are not a valid fixed point). Hash unchanged.


## 0.12.0 — 2026-10-21; npm release 2026-11-18 (includes 0.11.0, which had no npm release of its own)
**Kept key lists (last-known-good); no hash change, no payload change.** Answers @giskard09's question
on x402-foundation/x402#3304: what happens to signed receipts when the issuer's origin stops resolving.

- **New export `golden-vector-provenance/audit`:** the `gvp-audit` engine (`auditRoute`, `safeAuditRoute`, `summarize`, `toMarkdown`) for programs that audit bodies in process instead of through the CLI. No behaviour change.
- **Outside contributions in this release (tools and vectors only, no runtime change):**
  `tools/check-refusal-roundtrip.mjs` by goun7 (PR #3): every refusal listed in `docs/REFUSALS.md` must
  round-trip against a throw in the code, now part of `npm test`. `tools/tenprint-mldsa65/` by 0xsims
  (PR #4): the `/3` ML-DSA-65 vectors re-signed and verified with `@noble/post-quantum` 0.3.0, run with
  `npm install && npm run check` in that folder (it has its own dev dependency).

- **Spec §6.2:** the key list is append-only. A `keyId`, once listed, MUST stay bound to the same `alg`
  and `publicKey`.
- **Spec §6.3, "Kept key lists":** a verifier MAY keep the key lists it has fetched from an origin (first
  binding wins) and use them after the origin stops resolving. A kept list proves presence, never
  absence. Origin unreachable and the key is kept → evaluated against the kept entry; not kept →
  `unverifiable` as before. A fetched list that drops or rebinds a kept `keyId` → the kept entry governs
  and the discontinuity (`dropped` / `rebound`, by the kept `keyId`) MUST be reported. Every result that
  rests on a kept entry reports `keptAt` (RFC 3339).
  Without a kept list, a dead origin still leaves its signed receipts `unverifiable`, by design.
- **References:** `verifyAttestation(..., { kept })` (JS) and `verify_attestation(..., kept=)` (Python;
  the result still unpacks as a 3-tuple, with `.info` for `keptAt` / `discontinuity`); `keepKeyList()`
  / `keep_key_list()`; `createKeyListResolver()` keeps every successful fetch, exposes `kept(origin)`,
  and accepts a persisted `keptSeed`.
- **Spec §9:** the key-list fetch SHOULD be made over HTTPS (a kept list pins its first fetch); key
  compromise is outside the key list, and §7 is the remedy per answer.
- **Vectors:** `vectors/attestation-kept.json` (15 cases, Ed25519 only so it regenerates
  byte-for-byte), including two LIMIT cases showing what a verifier with no history cannot detect.
  The existing `/3` vectors and outcome table are unchanged. JS and Python: 0 failures.

## 0.11.0 — 2026-10-21 (no npm release of its own; shipped in 0.12.0)
**Signed-payload shape `GVP-Attestation/3`, ML-DSA-65, and key-first verification; no hash change.**
Planned on x402-foundation/x402#3234 (2026-10-16) after review by 0xsims and whawk46.

- **Spec §6 is algorithm-agile.** New shape `GVP-Attestation/3` = `/2` plus a signed `alg` member.
  `/1` and `/2` keep verifying unchanged and read as `alg: "Ed25519"`, the same way a missing
  `payloadVersion` means `/1`. Listed algorithms: `Ed25519` and `ML-DSA-65` (FIPS 204, **pure**, **empty
  context string**, fixed normatively in §6.1 so `node:crypto` and WebCrypto/pqcrypto agree bit-for-bit).
- **Key-first dispatch (§6.3).** The verifier takes the algorithm from the key entry in the issuer's key
  list, never from the receipt (RFC 8725 §3.1). Outcomes are `verified` / `unverifiable` /
  `contradicted`, with the split chosen so no rewritable field lets an intermediary pick `unverifiable`:
  key list unfetchable or `key.alg` unimplemented → `unverifiable`; `keyId` missing from a fetched list,
  signed `alg` ≠ `key.alg`, embedded key ≠ listed key, or a bad signature → `contradicted`.
- **Key list (§6.2):** `{ issuer, keys: [{ keyId, alg, publicKey }] }`, located at
  `/.well-known/gvp-keys.json` on the origin the verifier paid, never from a receipt field. Under `/3`,
  `keyId` is REQUIRED and the embedded `publicKey` OPTIONAL. Signatures and keys travel in the body or by
  `keyId`, never in a header (ML-DSA-65: 3,309-byte signature, 1,974-byte SPKI key).
- **Bounded refetch (§6.3, whawk46):** a miss refetches once; refetches are coalesced per origin, gated
  by a freshness floor (RECOMMENDED 60 s) and conditional (`If-None-Match`). A failed refetch is
  `unverifiable`. `createKeyListResolver()` in `ref/js/attest.mjs` implements it.
- **References:** `verifyAttestation()` (JS) / `verify_attestation()` (Python) return the §6.3
  outcome; `attest()` signs with Ed25519 or ML-DSA-65 by key type. `verifyAttest()` is unchanged.
- **Vectors:** `vectors/attestation-v3.json` (8 Ed25519, re-signed byte-for-byte by Python; 8
  ML-DSA-65, verify-only because signing is hedged) and `vectors/attestation-outcomes.json` (24 cases,
  including `/1` and `/2` receipts without `keyId` still verifying (matched by embedded `publicKey`), keyId missing → contradicted, key list unreachable → unverifiable, and a non-empty-context
  ML-DSA-65 signature → contradicted). Both references: 0 failures. The ML-DSA-65 positive vectors here
  were generated by this repo; the independent set offered by 0xsims is still welcome as the
  cross-check.
- `tools/check-attestation-v3.mjs` (in `npm test`), `tools/gen-attestation-v3.mjs`; schema
  `signature` accepts `/3` (`keyId` required there, `alg` ∈ {Ed25519, ML-DSA-65}).

## 0.10.0 — 2026-09-19; npm release 2026-09-20
**Two reviewer-filed fixes, one reviewer-proposed audit class; no hash change.**

- **`schema/receipt.schema.json`: `fixedPointVersion` is an enum of `/1` and `/2`** (was a `const` of
  `/1`). Reported by cv-scvd as [issue #1](https://github.com/SolomonisBlack/golden-vector-provenance/issues/1)
  on 2026-08-27 and left unanswered for three weeks: a conformant `/2` receipt failed validation against
  this file. Mirrors how `signature.payloadVersion` already handles the split.
- **Refusal-drift check** (`docs/REFUSALS.md` + `tools/check-refusal-drift.mjs`, in `npm test`).
  Property filed by goun7 as [issue #2](https://github.com/SolomonisBlack/golden-vector-provenance/issues/2):
  the documented refusal list and the `throw` sites in `ref/js/gvp.mjs` and `middleware/index.mjs` must
  be exact reflections of each other in both directions, and every listed refusal must reach the digest
  0 times. Fifteen refusals listed and probed. Negative-self-tested: a throw added without an entry, and
  an entry whose throw was removed, both fail; a rename in both passes.
- **`attachProvenance` under `"body"` compares canonical bytes, not digests**, so the carriage-mismatch
  refusal reaches the digest 0 times like every other refusal (it previously hashed twice and then
  threw, the hash-then-discard case the counter cannot see).
- **`gvp-audit`: `ambiguous-absence`** (low). Class proposed by stillmarcus24 on x402#2887 (2026-09-19):
  an absence-like value with no sibling status/ok/error/code member, so "nothing was there" and "the
  instrument failed" may be byte-identical. Held to their companion rule: the detector reproduces a
  known answer in `audit/test.mjs` (their described corpus shape: a sibling boolean disambiguates; the
  same string without one is flagged) or its run is void.
- **`docs/CARRIAGE-PROFILES.md` C3: the vocabulary names `/1` and `/2`** (said "currently only
  `GVP-FixedPoint/1`" while §2.1.3 already defined `/2`, so a verifier following it would reject a valid
  `/2` value). Now the explicit set, matching the schema enum, plus the §2.1.1 rule for an unknown
  identifier. Reported by the asqav-registry reviewer on jagmarques/asqav-registry#10 (2026-10-20).
- README: fourth independent reproduction of the normative worked vector recorded (goun7, separate
  RFC 8785 implementation, 134 bytes / `81ea1f22…`; re-run here from a clean clone the same day).

## 0.9.0 — 2026-09-18
**Two reviewer-driven additions; no hash change.**

- **`resultCarriage` in the middleware** (x402#3304 carriage table, raised by kopko13 2026-09-16,
  confirmed by giskard09 and whawk46). `attachProvenance(body, fp, { resultCarriage: "body" })`,
  `expressProvenance(build, { resultCarriage })`, `honoProvenance(build, { resultCarriage })`,
  plus `recoverResult(body, carriage)` and `fixedPointFromBody(body, {...})`. Under `"body"` the answer
  stays at the root of the response (no wrapper, no duplicate payload) and the block declares
  `resultCarriage: "body"`; under `"member"` (default) nothing changes and the member is omitted. The
  block now also restates `method` and `dataVintage` beside the hash, as the carriage table requires.
  Attaching under `"body"` asserts that the fixed point's `result` equals the body minus `extensions`,
  so an issuer cannot declare a carriage it does not satisfy. Same fixed point, same hash either way;
  the worked vector reproduces under both.
- **Hash-invocation-count check** (`tools/check-hash-count.mjs`, in `npm test`; shape credited to
  goun7 / Tamga AT-034 on x402#2887, 2026-09-17). A test-only seam `hooks.beforeDigest` in
  `ref/js/gvp.mjs` (default no-op) lets the check count digests: every refusal path (non-finite, NaN,
  depth > 100, missing/extra/non-object member set) reaches the digest **0** times; the green path and
  the tamper path **exactly 1**. Negative-self-tested: a flipped expected count fails the check. A
  bullet list of refusals is a claim; this is the evidence.

## 0.8.0 — 2026-09-18
**New tool, no normative change, no hash change.** Everything below the 0.7.0 line still holds.

- **`gvp-audit`** (`audit/`, bin `gvp-audit`) — the closure audit for x402 sellers. Reads served
  response bodies (offline) or fetches free surfaces (never pays a 402) and reports, per route: hidden-input
  signals (clock keys, datetimes, UUIDs, epochs near now, relative windows; key-based rules apply to
  primitive values only), carriage fit (`member` vs `resultCarriage:"body"`), format violations (integers
  beyond 2^53-1 as numbers, duplicate member names via a raw-text scanner, depth > 100), vintage
  candidates and their `GVP-FixedPoint/2` grammar, existing provenance (C1 member/body, C2 `provenance`
  block) re-derived with the reference hash, and drift between two samples of the same route classified
  as clock / nonce / runtime / vintage / data. Verdict vocabulary is deliberately honest:
  `no-closure-violation-found` (never "closure-safe"), `review-needed`, `hidden-inputs-found`,
  `format-violation`, `out-of-scope`. `--strict` for CI. Why now: the first seller to run a real catalogue
  against x402#3304 found three request-time-clock members on routes that were closure-safe by handler
  code (kopko13, 2026-09-17); this finds that class before a buyer does. 82-check suite in
  `audit/test.mjs` (unit + CLI end-to-end on generated fixtures); live-run against x402toll.com free
  surfaces caught and fixed two false-positive classes (schema property objects under keys like `date`,
  prose descriptions) before release. Output is ASCII-only so Windows consoles render it.
- Docs from the Unreleased section below are now released with this version.

## Unreleased-then-released with 0.8.0 (docs only, on `main` above 0.7.0)
No normative change; no hash changes.

- **`examples/plain-http/`** — an issuer and a requester-side verifier on Node's built-in `http` with
  no payment protocol imported anywhere: the rail-agnostic claim made executable. Reproduces the
  middleware vector (`sha256:7236fd58…`) and exercises all four verification outcomes; wired into
  `npm test` as `check:plain-http`. Follows the 0.7.0 envelope (`method`/`dataVintage` top-level);
  will move to the x402#3304 carriage when that text settles.
- **README correction** (2026-09-15, at giskard09's request) — the "three independent cross-checks"
  line had credited giskard09/argentum-core with "7 preimages, one anchored on Base mainnet"; that
  conflated their 2026-08-24 canonicalization cross-check over 14 of their own `action_ref` preimages
  with a separate repository's anchor that was a proposed shape, never built. The line now cites
  their 2026-09-15 review on x402#3304 (normative worked vector reconstructed and hashed with a
  third-party RFC 8785 library, byte-exact; two fresh preimages) and keeps the correction visible.
- **`docs/CARRIAGE-PROFILES.md`** (2026-09-15) — names the three carriages a `responseHash` travels
  in: C1 the x402 `extensions["response-provenance"]` envelope (middleware, #3304), C2 the original
  `provenance` block x402toll.com still emits, C3 a `response_provenance` extension field for signed
  compliance-receipt profiles (scope signed-payload; vocabulary stated so an independent verifier can
  validate it). Same bytes under every carriage; the carriage is never inside the hashed object.
- **`docs/MEASURED-NOT-CLAIMED.md`** (2026-09-15) — explainer: the x402.org counter episode
  (McGlynn 2026-09-06; Visa/Artemis July 2026 filtering 89% of dollar volume), the USENIX Security
  2026 x402 attack paper, and what a re-derivable hash does and does not prove. Dated sources inline.
- **`docs/COMPLIANCE-MEMO-ART50-ART12.md`**: one page for audit/compliance vendors on EU AI Act
  Art. 50(2) and Art. 12. The mapping wording and the Article 12 date in the first version were
  corrected on 2026-11-18; see "Unreleased" at the top of this file.

## 0.7.0 — 2026-08-26
**Four normative rules, all from external conformance review, all backwards-compatible (`GVP-FixedPoint/1`
is frozen and every existing hash is byte-identical).** These accumulated on `main` above published npm
0.6.0 and are released together here.

- **`GVP-FixedPoint/2` pins `dataVintage`** (spec §2.1.3). `/1` typed it as an unconstrained `<string>`,
  so `"July 2026"`, `"2026-07"`, `"2026.0"` all hashed differently for identical data — a divergence that
  had already fired between this repo's own vectors and its reference service. `/2` requires ISO 8601
  reduced precision (`YYYY | YYYY-MM | YYYY-MM-DD`), precision significant, lexical order = chronological.
  Vectors `vectors/expected-v2.json`, gate `tools/check-fixedpoint-2.mjs`. Raised by @seancrecord (scvd.store).
- **`dataVintage` completeness** (spec §2.1.3). It MUST characterise **all** sources that contributed to
  `result`, MUST be the **oldest** where they differ, and a seller who cannot enumerate them MUST NOT emit
  a `responseHash` — which is §2.1.2 restated (an un-enumerable source is a hidden input). Raised by
  @kopko13 (Sirenic) from a live multi-source catalogue.
- **§2.1.2 closure rule** (normative). An issuer MUST NOT emit a `responseHash` when `result` depends on
  anything outside the fixed point. A failed re-derivation is therefore a disjunction — altered artifact
  OR a hash issued in violation — and a verifier need not (cannot) attribute between them for the finding
  to stand. Raised by @seancrecord; the first draft's "only remaining explanation" was itself wrong (a
  MUST NOT does not prevent its own violation) and was corrected in the same review.
- **§8.1 verifier precondition** (normative — the spec's first constraint on verifiers rather than
  issuers). A party MUST NOT state a re-derivation failure unless its own canonicalizer passes the L1
  vectors, the independent-implementation JCS gate, and the rule set's vectors. `npm run verifier-precondition`.

**Also:** `interop/scvd/` — a working conformance check offered to the scvd.store desk (independent
canonicalizer, 31/0, offline). **Licensing made machine-classifiable** — `LICENSE` is now the verbatim
Apache-2.0 text (the repo previously reported `NOASSERTION` because `LICENSE` was a pointer document);
the dual-licence split moved to `LICENSING.md`; the spec's CC-BY-4.0 grant is unchanged.

> **npm note:** npm `golden-vector-provenance@0.6.0` (published 2026-08-23) predates all of the above and
> does **not** contain it. This git tag `v0.7.0` is the accurate snapshot. Publishing npm 0.7.0 to match
> is an owner-gated follow-up; until then, pin the git tag, not the npm 0.6.0 package, for these rules.

## 0.6.0 — 2026-08-23
**`fixedPointVersion` is now bound — inside the signed L2 payload.** Round 3 of external review on
x402-foundation/x402#3234 demonstrated against 0.5.0 that the field, emitted beside the hash but
*outside* the signed payload, could be **stripped** (a 0.5 receipt became indistinguishable from 0.4 —
the silent skew 0.5.0 meant to close) or **forged** to an unsupported rule set (denial of verification)
while the signature still verified. Fix: a second signed-payload shape **`GVP-Attestation/2`** adds
`payloadVersion` + `fixedPointVersion` INSIDE the Ed25519-signed object (spec §6). Stripping or forging
now fails the signature; `tools/check-l2-binding.mjs` reproduces the reviewer's four-case table and
expects the flip. **`responseHash` is untouched** (not in the hashed L1 fixed point), so every hash and
all L1 vectors are byte-identical. `GVP-Attestation/1` (legacy 6-field) stays valid for receipts already
issued; shape is selected by the declared `payloadVersion` and NEVER guessed (no downgrade by trial).
New vectors `vectors/attestation-v2.json` — the same 8 canonicalization-adversarial cases (same fixed points, same `responseHash` values) re-signed under the `/2` shape; what is new is the signed payloads and signatures, not the inputs. The unsigned L1
`fixedPointVersion` is now documented honestly as informational (unauthenticated on a bare response).

## 0.5.0 — 2026-08-23
**Additive, no hash change.** The fixed-point member set is now a **named, frozen rule set,
`GVP-FixedPoint/1`** (spec §2.1.1). The middleware emits `fixedPointVersion: "GVP-FixedPoint/1"` beside
`responseHash`; the receipt schema gains an optional `fixedPointVersion`. It lives *beside* the hash, not
inside the hashed payload, so **every existing hash is unchanged** and the vectors still reproduce. Why:
with a constant member set, a future change would otherwise be silent — a verifier on one rule set and an
issuer on another would disagree indistinguishably from a forgery. Now a verifier reads the identifier
first and reports "unsupported rule set" by name. `GVP-FixedPoint/1` will never change; a different set is
a new identifier. Also resolves the spec-doc-vs-package version ambiguity (attestations are produced under
a named rule set, not a package version). From review on x402-foundation/x402#3234.

## 0.4.0 — 2026-08-23
**Behavior change (security fix, from review on x402-foundation/x402#3234).** The fixed point is now
strictly the five spec members `{endpoint, inputs, result, method, dataVintage}` — all required, no
extras. `provenanceBlock`/`attachProvenance` **throw** on a subset or superset; the Express/Hono
middleware serves the body unchanged *without* a provenance block (error on `res.locals.gvpError` /
swallowed in Hono). The emitted `fixedPoint` list is now the spec constant, not `Object.keys()` of the
input. Why: on a bare 200 a self-declared list was unbound — a seller could drop `inputs` from both the
hash and the list and stay internally consistent. Also: `endpoint`+`inputs` being required means the
hash binds the *question*, not only the answer. If you passed extra fields (e.g. `timestamp`), remove
them — timestamps belong in the L2 attestation, not the fixed point.

## 0.3.0 — 2026-08-22
Add `golden-vector-provenance/middleware`: `expressProvenance`, `honoProvenance`, `provenanceBlock`,
`attachProvenance`. Hono adapter drops a stale `content-length` before re-wrapping.

## 0.2.0 — 2026-08-20
First public release. Canonicalization normatively RFC 8785 (JCS), gated byte-for-byte against an
independent implementation (`tools/check-jcs.mjs`). Full Apache-2.0 / CC-BY-4.0 licence texts.
