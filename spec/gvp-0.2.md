# Golden-Vector Provenance (GVP) — v0.2

**Status:** Draft. **Intended track:** an open, neutrally-governed provenance standard for computed
answers, submittable as a companion/extension to x402. **License:** this document CC-BY-4.0; reference
code Apache-2.0.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be interpreted as described in
RFC 2119 / RFC 8174.

## 1. Abstract & trust model

GVP makes a computed answer **independently reproducible**: the answer travels with a canonical
SHA-256 **fixed point** over exactly what determines it — `{endpoint, inputs, result, method,
dataVintage}` — so a consumer recomputes the answer and checks the hash rather than trusting the
issuer. This is **recompute-trust**, and it is PRIMARY. An optional Ed25519 issuer attestation (§6)
and an optional on-chain identity anchor (§4, L3) add *who issued the record and when* — they MUST NOT
be construed as evidence that the answer is **correct**; correctness is established only by
reproduction (§2–§3).

## 2. The fixed point and canonicalization (normative)

### 2.1 The fixed point
The hashed object, called the **fixed point**, is exactly:

```
{ "endpoint": <string>, "inputs": <JSON>, "result": <JSON>, "method": <string>, "dataVintage": <string> }
```

No other member participates in the hash. In particular a timestamp MUST NOT be included in the fixed
point (timestamps belong in the attestation, §6). `dataVintage` is the **only** permitted axis of
variation: the same fixed point MUST always produce the same hash, forever, modulo a declared
`dataVintage`.

**All five members are REQUIRED and the set is closed.** An implementation MUST NOT emit a
`responseHash` over a subset (e.g. omitting `inputs`) or a superset of these members. Two consequences
are deliberate:

- **The fixed point is fixed, not self-declared.** Where an emitted artifact lists which fields were
  hashed (e.g. the `fixedPoint` array in the x402 `response-provenance` extension), that list is the
  spec constant `["endpoint","inputs","result","method","dataVintage"]`, never a description supplied by
  the issuer. On a bare response with no signed receipt, a self-declared list would be unbound: an issuer
  could drop `inputs` from both the hash and the list and the artifact would remain internally
  consistent. Pinning the member set closes that — a verifier always recomputes over the five spec
  members, so any omission changes the hash and is detected.
- **The hash binds the question, not only the answer.** Because `endpoint` and `inputs` are required,
  `responseHash` attests "this `result` answered *this request*", not merely "this `result` is
  unaltered". An artifact that bound only the answer would let an issuer re-attach a valid hash to a
  different request.

A verifier MUST reject an artifact whose fixed point is missing any member or carries an extra one, and
MUST recompute the hash over exactly these five members rather than over whatever an issuer declares.

### 2.1.1 The fixed-point rule set is versioned by name, beside the hash
The five-member definition above is a **named, frozen rule set**: **`GVP-FixedPoint/1`**. Because the
fixed point is a constant rather than an issuer-declared list, a future change to the member set would
otherwise be *silent*: a verifier built for one rule set and an issuer using another would compute
different hashes over the same logical response, indistinguishable from a forged or corrupted hash. To
make such skew visible and nameable rather than silent:

- Any artifact that carries a `responseHash` MUST also carry the identifier of the rule set that defined
  its fixed point, as a sibling field **`fixedPointVersion`** — e.g. in the x402 `response-provenance`
  extension block. For this document's rule set the value is the string `"GVP-FixedPoint/1"`.
  **Backward-compatibility carve-out for the Verification Receipt (§5):** receipts issued before this
  section existed carry no `fixedPointVersion`; the receipt schema therefore keeps it OPTIONAL so those
  receipts remain valid. A verifier MUST treat a receipt with no `fixedPointVersion` as
  `"GVP-FixedPoint/1"` (the only rule set that existed before this field did). New receipts SHOULD carry it.
- The identifier lives **beside** the hash, never inside the hashed L1 fixed point. Placing it inside
  would change every existing hash and break the §2.1 guarantee that the same fixed point always
  produces the same hash.
- **Where it is bound.** At L1 (a bare response, no signature) `fixedPointVersion` is an unauthenticated
  string: it CAN be stripped or forged, because nothing signs a bare L1 response. This document does
  NOT claim otherwise. It becomes **tamper-evident at L2**: under signed-payload shape
  `GVP-Attestation/2` (§6) the identifier is a member of the **Ed25519-signed attestation payload**, so
  stripping or forging it fails the signature. L1 therefore proves *re-derivability*; L2 proves
  re-derivability **and** binds the rule-set claim. An issuer that needs the claim bound MUST emit L2.
- A verifier MUST read `fixedPointVersion` before recomputing. An unknown or unsupported identifier MUST
  be reported as **"unsupported fixed-point rule set"**, never as a hash mismatch or forgery. At L2 the
  identifier a verifier recomputes under is the one the signature covers: it rebuilds the signed payload
  from the receipt's `fixedPointVersion` member (§6.4), so a stripped or forged value fails the
  signature instead of being believed. The absent-means-`/1` rule above applies only where nothing
  signs the identifier (a bare L1 response, or a `/1` receipt); under `/2` and `/3` a missing
  `fixedPointVersion` is `contradicted`, never defaulted.
- **`GVP-FixedPoint/1` is frozen.** It will never gain or lose a member. A need for a different member
  set MUST be published as a new identifier (`GVP-FixedPoint/2`, …) with its own conformance vectors; it
  MUST NOT be introduced by editing this definition.

This also resolves the document-vs-package versioning ambiguity: an attestation is produced under a
named rule set (`GVP-FixedPoint/1`) and a named receipt format (`GVP-Receipt/0.2`, §5), not under "the
spec at some package version"; those names are stable across document revisions.

### 2.1.2 Closure: the result MUST be a function of the fixed point (normative)

The rule above says the same fixed point always produces the same hash. That is a statement about
*hashing*. This section states the matching requirement about *issuing*, because without it a failed
re-derivation is unfalsifiable.

**An issuer MUST NOT emit a `responseHash` for a response whose `result` depends on any input not
present in the fixed point.** If reproducing `result` requires a clock, a live feed, a random draw,
mutable server state, or any value the verifier cannot see in `{endpoint, inputs, method, dataVintage}`,
that endpoint is **out of scope for GVP** and MUST NOT claim conformance at any level.

The hidden-input case is why this must be normative rather than advisory. Consider a re-derivation that
fails. Before this section existed, two explanations competed:

1. the artifact was altered, or
2. the result legitimately moved, because it depended on something outside the fixed point.

While (2) is permitted, no failed re-derivation can be acted on at all, and `responseHash` degrades from
evidence into a claim about the issuer's good intentions — the issuer answers "the data moved" and the
verifier has no reply.

**What this section does, stated precisely.** A normative MUST NOT does not make (2) impossible; it
makes (2) a violation. So a failed re-derivation now means:

1. the artifact was altered, **or**
2. the issuer emitted a `responseHash` it was not permitted to emit.

**Both are defects, and a verifier does not need to decide which one it is** for the finding to stand.
That is the property that matters, and it is stronger than attribution: deciding between (1) and (2)
would require seeing the issuer's internals, which a third-party verifier by definition cannot do.
Requiring attribution would make the check unissuable by exactly the parties it exists to serve. "The
data moved" is no longer a defence, because an issuer for whom the data can move was never permitted to
emit the hash — the answer stops being an excuse and becomes an admission of (2).

A finding SHOULD therefore be stated as the disjunction rather than picking a side: *this hash does not
re-derive from the declared fixed point; the artifact was altered or it was issued in violation of
§2.1.2.* Naming one branch that the verifier cannot actually distinguish would overclaim.

**There is a third branch, and it is not the issuer's.** A re-derivation can also fail because:

3. the *verifier's* canonicalization is wrong.

JCS is precisely the surface where that happens quietly — number formatting, non-ASCII escaping, key
ordering across surrogate pairs. A verifier whose canonicalizer is a hair off produces failed
re-derivations against perfectly clean artifacts, and from the outside those findings are
indistinguishable from (1) and (2). In that state the verifier is the defect, publishing accusations
against issuers who did nothing wrong.

(3) is deliberately **not** a third clause in the finding. A finding that hedged "…or our own arithmetic
may be broken" would be unusable. It is instead excluded *before* a finding may be stated — see
**§8.1**, which makes verifier conformance a precondition rather than an assumption. That is the same
move as §2.1.2 itself: the earlier draft of this section reasoned in a world where issuers obey the
rule; naming (3) without §8.1 would reason in a world where the verifier's arithmetic is correct.
Neither is the world a conformance desk operates in.

Time-varying data is not excluded from GVP; **hidden** time-varying data is. A live rate becomes
conformant the moment it is lifted into the fixed point — as an explicit member of `inputs` (the quoted
rate the caller supplied or the issuer echoes back), or as the `dataVintage` axis (§2.1.3). The
discipline is that everything the answer depends on is visible to the party checking it.

*Rationale: raised by @seancrecord (scvd.store conformance desk, 2026-08-24), who observed that a defect
class is only usable if it carries what would falsify it. GVP had no such sentence; this is it. The
falsifiable-but-not-attributable distinction, and the requirement to state the finding as a disjunction,
are theirs too (2026-08-25) — the first draft of this section claimed forbidding (2) left (1) as "the
only remaining explanation", which is false: a rule does not prevent its own violation.*

### 2.1.3 `dataVintage` MUST be machine-comparable (rule-set change — see §2.1.1)

`dataVintage` was previously typed only as `<string>`, with no constraint on its representation. That is
not sufficient for interop, and the failure mode is specific: **JCS canonicalizes the JSON, not the
semantics of a value.** Two honest implementations describing the same data year as `"July 2026"`,
`"2026-07"`, `"2026.0"` and `1783987200` all produce well-formed, spec-conformant, *mutually
irreproducible* hashes over otherwise identical data.

This is not hypothetical. At the time of writing this repository's own conformance vectors used
`"2026.0"` while its reference service published `"July 2026"` — one project, two representations of the
same data year, neither wrong under the old text.

Under **`GVP-FixedPoint/2`**, `dataVintage` MUST be an **ISO 8601 calendar date at reduced precision**,
one of exactly three forms, and nothing else:

```
YYYY          e.g. "2026"        the data is current as of that year
YYYY-MM       e.g. "2026-07"     … that month
YYYY-MM-DD    e.g. "2026-07-01"  … that day
```

Normative rules for `GVP-FixedPoint/2`:

- The value MUST match `^[0-9]{4}(-[0-9]{2}(-[0-9]{2})?)?$` and MUST be a real calendar date at the
  precision given. A verifier MUST reject a fixed point whose `dataVintage` does not match.
- Precision is **significant**, not decorative: `"2026"`, `"2026-07"` and `"2026-07-01"` are three
  different vintages and hash differently. Declare the precision you actually have; padding a year out
  to a day asserts a currency you cannot support.
- No time component, no timezone, no offset. `dataVintage` denotes the currency of the underlying
  reference data, not an instant. A timestamp still MUST NOT enter the fixed point (§2.1).
- Ordering falls out for free: under this grammar lexical comparison equals chronological comparison, so
  a verifier can decide which of two vintages is newer without parsing.

`GVP-FixedPoint/1` is unchanged and remains valid: it is frozen, and receipts declaring it MUST still be
verified under its rules (§2.1.1). Its `dataVintage` stays an unconstrained `<string>`. An implementation
moving to `/2` re-hashes its artifacts under the new rule set and declares
`fixedPointVersion: "GVP-FixedPoint/2"`; because that identifier is inside the signed payload at L2
(§6), the migration is detectable rather than silent — which is the entire reason the identifier exists.

**Completeness: `dataVintage` covers EVERY source that contributed to `result`, or the hash is not
emitted.** Format alone is not enough. A single scalar over a `result` assembled from several sources is
not a vintage — it is the vintage of whichever source the implementer happened to think of, and it reads
as complete to a buyer who cannot see the others. So, normatively, under `GVP-FixedPoint/2`:

- `dataVintage` MUST characterise **all** sources that contributed to `result`, not the freshest, not
  the most prominent, and not the one most convenient to state.
- Where contributing sources carry different vintages, the value MUST be the **oldest** of them. The
  weakest link is the honest claim; naming the newest asserts a currency the answer does not have.
- **A seller who cannot enumerate the sources that contributed to `result` MUST NOT emit a
  `responseHash` at all.** Note this is not a new prohibition — it is §2.1.2 restated. A source you
  cannot enumerate is an input the verifier cannot see, which is precisely a hidden input, and the
  closure rule already forbids issuing over one. Approximating the vintage instead would produce a
  well-formed hash over a quietly false claim, which is worse than no hash.

The precision grammar above interacts with this deliberately. A multi-source answer whose oldest
contributor is only known to the month declares `"2026-07"`, not `"2026-07-01"` — the coarse value is
the accurate one, and the spec must not reward padding it out to look precise.

*Rationale: raised by @seancrecord (scvd.store conformance desk, 2026-08-24). The completeness rule was
raised separately by @kopko13 of Sirenic (sirenic-eu/sirenic-examples#2, 2026-08-26), from a live
catalogue whose comparison routes combine a live registry, a monthly bulk stock, a court-filings feed and
a deliberately frozen source — and from having been bitten before by a freshness field that named three
of four contributing sources and therefore read as complete.*

### 2.2 Canonical JSON (byte-level; this is the interop boundary)
Two implementations interoperate only if they produce **identical bytes** before hashing.

> **Canonical JSON in GVP is [RFC 8785, the JSON Canonicalization Scheme (JCS)](https://www.rfc-editor.org/rfc/rfc8785).**
> An implementation MUST serialize the fixed point exactly as RFC 8785 specifies. RFC 8785 is
> normative here; where anything in this document appears to disagree with it, **RFC 8785 governs.**

This is deliberate and it is the whole of the implementation burden: GVP defines **no bespoke
serialization**. A conforming implementation SHOULD simply call an existing JCS library rather than
write canonicalization code. Verified implementations are listed in RFC 8785 Appendix G, and include
`canonicalize` (npm, JavaScript), `erdtman/java-json-canonicalization` (Java), and the
`cyberphone/json-canonicalization` ports (Go, .NET/C#, Python 3); `json-canon` is a further Go
implementation. Reusing one of these is the recommended path to conformance.

**GVP adds exactly three constraints on top of JCS**, all of them restrictions rather than changes to
the byte format:

1. **Non-finite numbers** (NaN, ±Infinity) MUST be rejected. They are not valid JSON and MUST NOT
   appear in a fixed point. (RFC 8785 likewise excludes them.)
2. **Object keys MUST be unique**, and SHOULD be ASCII.
3. **Nesting depth SHOULD be bounded** — the reference implementations reject depth > 100 — so a
   hostile deeply nested payload cannot cause a stack overflow. This is an implementation safety
   limit, not a change to the serialization.

#### 2.2.1 Informative restatement (non-normative)
For readers implementing from scratch, or auditing an existing serializer, JCS amounts to the
following. **This restatement is informative only**; RFC 8785 is the authority.

1. **Objects:** members are emitted with keys sorted ascending by UTF-16 code unit. Format: `{` then,
   for each key, `<canonical-string(key)>` `:` `<canonical(value)>` joined by `,`, then `}`. **No
   whitespace.**
2. **Arrays:** `[` then each element's canonical form joined by `,` then `]`. Order is preserved.
3. **Strings:** JSON string escaping — a `"` delimiter; escape `"` `\` and the C0 control characters
   (U+0000–U+001F) using `\"` `\\` `\b` `\f` `\n` `\r` `\t` or `\u00XX` (lowercase hex). All other
   characters, **including non-ASCII, are emitted raw as UTF-8** and MUST NOT be `\u`-escaped. (This is
   the common divergence: a serializer that escapes non-ASCII, e.g. Python's default `ensure_ascii=True`,
   is non-conformant.)
4. **Numbers:** serialized per the ECMAScript `Number`→`String` algorithm (RFC 8785 §3.2.2.3):
   shortest round-tripping decimal; integers carry **no** decimal point and no trailing zeros; no
   leading `+`; no leading zeros. A whole-valued number is serialized without a fractional part
   (`1500`, never `1500.0`). Exponential form is used exactly when the decimal exponent is `< -6` or
   `>= 21`, written `e` + sign + unpadded exponent (`1e-7`, `1e+21`). `-0` serializes as `0`. Numbers
   are IEEE-754 doubles: a JSON integer beyond ±2^53 is treated as its nearest double (identically on
   both sides).
5. **Booleans / null:** the literals `true`, `false`, `null`.

#### 2.2.2 Evidence for the JCS claim
This equivalence is **gated, not asserted**. `tools/check-jcs.mjs` diffs the GVP reference
canonicalizer against the independent `canonicalize` library (an implementation listed in RFC 8785 Appendix G)
byte-for-byte and fails the build on any divergence. As of 2026-08-20 it reports **0 divergences across
39 comparisons**: all 8 L1 conformance vectors, all 8 L2 attestation payloads, and 15 adversarial
probes covering key ordering (ASCII, mixed case, non-ASCII keys, shared prefixes), ECMAScript number
edge cases (`1e21`, `1e-7`, `5e-324`, `1e16`, `0.1+0.2`), `-0`, safe-integer bounds, raw UTF-8, emoji
and surrogate pairs, control characters, unescaped solidus, empty containers, and nested arrays.

Both reference implementations (`ref/js`, `ref/py`) implement the full ECMAScript number algorithm and
are byte-identical to each other across every vector, so the JS↔JCS result carries to Python. The JS
reference is also byte-identical to the deployed x402toll implementation, so receipts issued before
this document remain valid.

## 3. Hashing (normative)

```
responseHash = "sha256:" + lowercase_hex( SHA-256( UTF-8-bytes( canonical(fixedPoint) ) ) )
```

The `sha256:` prefix is REQUIRED. The digest is lowercase hex, 64 chars. An implementation claiming
conformance MUST reproduce every `expectedHash` in `vectors/expected.json`.

## 4. Conformance levels

| Level | Name | Requirements |
|---|---|---|
| **L1** | Reproducible | The answer carries `responseHash` (§3) **and** a free, unauthenticated way to re-derive it (a golden-vector endpoint returning the canonical `inputs → result → hash`, or the fixed point itself). Anyone can recompute and compare. |
| **L2** | Signed | L1 **plus** an issuer attestation (§6: Ed25519 or ML-DSA-65) with a resolvable key-id; the issuer publishes the verifying public key in its key list. |
| **L3** | Anchored | L2 **plus** an on-chain identity binding for the issuer (e.g. an ERC-8004 `agentId` in a named registry/chain). |

A receipt (§5) declares its level implicitly by which members are present. L1 is the floor; a consumer
MUST be able to verify an L1 receipt with no secrets, no accounts, and no network access to the issuer
(only to the public re-derivation path, which itself is optional if the fixed point is included).

## 5. The Verification Receipt

A **receipt** is a portable record wrapping a fixed point plus its recompute-trust primitives and
(optionally) an attestation and anchor. Its normative JSON Schema is `schema/receipt.schema.json`
(draft 2020-12). A conformant receipt MUST validate against that schema and MUST satisfy:

- `responseHash` MUST equal the §3 hash of `{endpoint, canonicalInputs, result, method, dataVintage}`.
- `trustModel` MUST be `"recompute-trust"`.
- `howToVerify` MUST describe, in order, how to (a) recompute the fixed point, (b) re-derive for free,
  (c) tamper-check a stored copy, and (d) resolve issuer identity.
- If `signature` is present it MUST verify under §6; a present-but-invalid signature makes the receipt
  non-conformant (a consumer MUST reject it).

**What each check covers.** Every receipt member is in exactly one of these classes, and
`vectors/receipt.json` pins each class with cases:

| Class | Members | A change is caught by |
|---|---|---|
| Signed (§6.4) | `responseHash`, `endpoint`, `dataVintage`, `issuedAt`, `issuer.service`, `onChainAnchor.agentId`, `signature.payloadVersion`, `fixedPointVersion` (`/2`, `/3`), `signature.alg` (`/3`) | the signature |
| Hash-bound (§3) | `canonicalInputs`, `result`, `method` | the `responseHash` recomputation, not the signature |
| Signature members | `signature.signature` (the signature itself), `signature.keyId`, `signature.publicKey` | the signature check: they are not signed, but they are the signature or select its key (§6.3) |
| Unbound | every other member: `receiptVersion`, `issuer.name`, `issuer.url`, `tool`, `sources`, `trustModel`, `goldenVector`, `recheckUrl`, `howToVerify`, `disclaimer`, `signatureNote`, `onChainAnchor` members other than `agentId`, and `signature.signed`, `signature.note` and any other `signature` member | nothing: informational |

A verifier MUST run both the signature check (§6) and the §3 recomputation; either alone leaves a class
unchecked. Two unbound members are easy to over-read:

- `recheckUrl` is an informational pointer to the issuer's re-check helper, typically an HTTP POST whose
  request shape is the issuer's. It is neither a key list nor a revocation list.
- `onChainAnchor.registry`, `chain` and `chainId` are not signed. A verifier that checks the anchor
  MUST take the registry and chain from its own context (the registry it trusts) and compare only the
  signed `agentId`.

## 6. Issuer attestation (L2)

The issuer signs the **attestation payload**, the canonical JSON (§2.2) of a **named payload shape**.
Three shapes are defined; the shape identifier is itself a member of the signed object, so a verifier
learns which shape to reconstruct *from the receipt* and an attacker cannot strip or forge it without
failing the signature:

```
GVP-Attestation/1  (legacy — receipts issued before fixedPointVersion existed; no payloadVersion member)
{ "responseHash": <string>, "endpoint": <string>, "dataVintage": <string>,
  "issuer": <string>, "agentId": <string|null>, "issuedAt": <RFC3339 string> }

GVP-Attestation/2  (Ed25519 only; no alg member)
{ "responseHash": <string>, "endpoint": <string>, "dataVintage": <string>,
  "issuer": <string>, "agentId": <string|null>, "issuedAt": <RFC3339 string>,
  "payloadVersion": "GVP-Attestation/2", "fixedPointVersion": <rule-set identifier, §2.1.1> }

GVP-Attestation/3  (current — /2 plus the signing algorithm, signed)
{ "responseHash": <string>, "endpoint": <string>, "dataVintage": <string>,
  "issuer": <string>, "agentId": <string|null>, "issuedAt": <RFC3339 string>,
  "payloadVersion": "GVP-Attestation/3", "fixedPointVersion": <rule-set identifier, §2.1.1>,
  "alg": "Ed25519" | "ML-DSA-65" }
```

`fixedPointVersion` is whichever rule set defined the receipt's fixed point (`"GVP-FixedPoint/1"` or
`"GVP-FixedPoint/2"`), copied from the receipt (§6.4); it is not a constant of the shape. Where each
member comes from in a receipt is §6.4.

- **Shape selection is explicit, never guessed.** A payload with no `payloadVersion` member is shape
  `/1`. A verifier MUST reconstruct the shape the receipt declares and MUST NOT try alternatives on
  failure (trying shapes until one verifies would let an attacker downgrade a `/3` receipt to `/2`, or
  a `/2` receipt to `/1`). New receipts SHOULD be `/3`; `/1` and `/2` remain valid for receipts already
  issued and keep verifying unchanged.
- **`fixedPointVersion` is bound here, at L2** — inside the signed payload of `/2` and `/3` — and
  nowhere else. It is deliberately NOT inside the hashed L1 fixed point (that would move every existing
  `responseHash`) and its unsigned L1 sibling (§2.1.1) is informational only.
- `/1`, `/2` and `/3` sign different byte strings for the same logical receipt; that is intended and
  the conformance vectors cover all three (`vectors/attestation.json`, `vectors/attestation-v2.json`,
  `vectors/attestation-v3.json`), and `vectors/receipt.json` covers them as full receipts.

### 6.1 Algorithms

The signature is computed over the UTF-8 bytes of the canonical payload string, with no pre-hash.
Two algorithms are defined:

| `alg` | Scheme | Signature bytes |
|---|---|---|
| `Ed25519` | Ed25519, RFC 8032 (pure) | deterministic: independent conformant signers produce identical bytes for the same key and payload |
| `ML-DSA-65` | ML-DSA-65, FIPS 204, **pure** (not HashML-DSA), **empty context string** (`ctx = ""`, 0 bytes) | hedged by default, so two runs differ; ML-DSA-65 vectors are verify-only |

- **`alg` is signed under `/3`.** `/1` and `/2` have no `alg` member; a verifier MUST read their
  algorithm as `"Ed25519"`, the same way a missing `payloadVersion` means `/1`. An ML-DSA-65 attestation
  therefore requires `/3`.
- **ML-DSA-65 mode is fixed.** A signer MUST use pure ML-DSA-65 with the empty context string, and a
  verifier MUST verify with the empty context string and MUST NOT try another context or HashML-DSA.
  Domain separation already comes from `payloadVersion` inside the signed bytes, so a fixed label would
  add a parameter for every implementation to get right and separate nothing further. The empty context
  is the default of `node:crypto` (`crypto.sign(null, msg, key)`) and of the common WebCrypto and
  pqcrypto bindings, so implementations agree bit-for-bit without options. A signature made under any
  other context or under HashML-DSA fails to verify and is reported as `contradicted` (§6.3).
- A new algorithm is added only by listing it in this table with its own conformance vectors.

### 6.2 Signature object, key list, and where the key list lives

- The `signature` object carries the base64 `signature`, the `keyId`, the `signed` recipe string and an
  informational copy of `alg` and `payloadVersion`. Under `/3`, `keyId` is REQUIRED and `publicKey`
  (base64 SPKI DER) is OPTIONAL; under `/1` and `/2`, `publicKey` is REQUIRED and `keyId` OPTIONAL, as
  before. The unsigned `alg` copy MUST NOT be used to select an algorithm (§6.3).
- **The signature and the key travel in the body, or the key by `keyId`; never in an HTTP header.** An
  ML-DSA-65 signature is 3,309 bytes and its SPKI public key 1,974 bytes, which base64 pushes past
  common header limits; a header that a proxy truncates or drops would turn a valid receipt into an
  unverifiable one.
- **Key list.** The issuer publishes every signing key it has ever used in a key list:

  ```
  { "issuer": <string>,
    "keys": [ { "keyId": <string>, "alg": "Ed25519" | "ML-DSA-65", "publicKey": <base64 SPKI DER> } ] }
  ```

  The list's `issuer` MUST equal the `issuer` member the issuer signs (for a receipt,
  `issuer.service`, §6.4). It is a label: the list's location (below), not this string, establishes
  whose keys they are, so a verifier MAY report a mismatch but it does not change the outcome.
  Each entry pins exactly one `alg`, and the key's SPKI algorithm MUST match it. Every attestation MUST
  be verifiable for the life of the receipt: the issuer MUST keep every historical key listed, so a
  receipt signed by a rotated-out key still verifies. The list is append-only: a `keyId`, once listed,
  MUST stay bound to the same `alg` and `publicKey` and MUST NOT be removed or rebound. An issuer MUST publish a key before the first
  receipt signed with it and SHOULD do so at least the freshness floor (§6.3) ahead.
- **Locating the key list.** A verifier MUST locate the key list from context it already holds, never
  from a field of the receipt: for a paid HTTP response, `/.well-known/gvp-keys.json` on the origin the
  verifier paid. Every receipt field, `issuer` included, is unauthenticated until the signature checks;
  resolving the list from one would let an intermediary rewrite it to an unreachable directory and
  steer the outcome to `unverifiable`.

### 6.3 Verification: key-first dispatch and outcomes (normative)

A verifier chooses the algorithm from the **key**, never from the receipt (the rule RFC 8725 §3.1 sets
for JWS). It reconstructs the declared payload shape, resolves the key list (§6.2), looks up `keyId`,
and verifies under the `alg` pinned to that key entry. Attestation verification terminates in exactly
one of three states, and implementations MUST NOT collapse them:

- **`verified`** — the signature verifies under the listed key and its pinned `alg`, and the signed
  `alg` equals the pinned `alg`. This proves issuance by the holder of that key, never correctness (§1).
- **`unverifiable`** — the verifier cannot evaluate the attestation, a statement about the verifier and
  not about the issuer: the key list cannot be fetched and no kept entry covers the receipt (see "Kept
  key lists" below); or the pinned `key.alg` is one the verifier does
  not implement; or the declared `payloadVersion` is one it does not implement.
- **`contradicted`** — evaluation ran and failed: the key list was fetched and does not contain
  `keyId`, and no kept entry holds it ("Kept key lists" below); or the signed `alg` (`"Ed25519"` for `/1` and `/2`) differs from the pinned `key.alg`,
  including an unknown string; or an embedded `publicKey` differs from the listed key; or a `/3`
  receipt lacks `keyId` or `alg`; or the signature does not verify.

**Receipts without `keyId`.** `keyId` was OPTIONAL under `/1` and `/2`, so a `/1` or `/2` receipt
without one is matched to the key list by its embedded `publicKey` (the pre-`/3` identity rule) and
then evaluated as above; an embedded `publicKey` that is not in the fetched list, and not in a kept
list, is `contradicted`. A
key-list entry without a string `keyId` never matches by key-id.

The split is deliberate. A rewritten `keyId`, `alg` or embedded key MUST NOT let an intermediary choose
`unverifiable` over `contradicted`. (The one deliberate exception is a `payloadVersion` the verifier
does not implement: a newer shape must stay reportable as "not understood here" rather than as forged,
which is why the shape identifier sits inside the signed bytes.) Because the issuer MUST keep every key it has used listed (§6.2), it cannot legitimately
issue a receipt whose `keyId` is missing from its own list, so a missing `keyId` is a contradiction,
not a lookup failure. Likewise an unknown signed `alg` cannot select an unimplemented primitive,
because the primitive comes from the key. A verifier MUST NOT try alternative keys, algorithms,
payload shapes or contexts after a failure.

**Refetch on a missing `keyId`, bounded.** A verifier holding a cached key list that does not contain
`keyId` refetches once before reporting `contradicted`; that is a fresh read of the same source, not a
search. Refetches MUST be coalesced per origin (concurrent misses share one in-flight fetch) and SHOULD
be gated by a minimum freshness floor (RECOMMENDED: 60 seconds) and use a conditional request
(`If-None-Match` / `ETag`) where the origin supports one. Within the floor the cached list *is* the
fresh read: a `keyId` missing from it (and from any kept list) is `contradicted` without another fetch. A refetch that fails
means the fresh read did not happen, so that miss is `unverifiable`, and the failed attempt is floored
the same way, including a first fetch that fails. Without the floor an on-path intermediary injecting random `keyId`s into concurrent responses could force one key-list fetch per
receipt. The floor bounds load only; it never moves a case between `unverifiable` and `contradicted`.

**Kept key lists (last-known-good).** A listed binding never changes (§6.2), so an entry a verifier
has fetched stays evidence for its `keyId` after the fetch. A verifier MAY keep the key lists it
fetches from an origin, folded into one kept list per origin in which the first binding seen for a
`keyId` wins, and MAY keep it after the origin stops resolving. A kept list establishes presence, never
absence:

- When the key list cannot be fetched, a receipt whose `keyId` (or, for a `/1` or `/2` receipt without
  one, embedded `publicKey`) is in the kept list is evaluated against the kept entry under the rules
  above. Any other receipt is `unverifiable`, as it would be without a kept list.
- When a fetched list drops or rebinds a `keyId` that the kept list holds, the issuer has broken §6.2:
  the origin changed hands, was compromised, or erred. The kept entry governs that `keyId`, and the
  verifier MUST report the discontinuity with the result: `rebound` if the fetched list has that
  `keyId` under another `alg` or `publicKey`, `dropped` if it lacks that `keyId`. A discontinuity shows
  that two fetches disagree, not which one was honest: a verifier whose first fetch was itself tampered
  with has pinned the wrong binding. What a consumer does with a result that carries a discontinuity is
  its own policy.
- A result that rests on a kept entry MUST be reported with the time that entry was last confirmed by
  a fetch (`keptAt`, an RFC 3339 timestamp), so a consumer can tell a key confirmed today from one last seen before the
  origin went away.

A kept list is the verifier's own state, built only from lists it fetched itself from the origin it
paid; a list obtained any other way (an archive, another verifier, a log) is outside this rule.
Blocking the fetch gains an intermediary nothing it did not already have: against a kept entry the outcome is still fixed by
the issuer's own key, and an absence the kept list cannot see stays `unverifiable`. GVP has no
key-revocation mechanism (§7 revokes answers, not keys), so a kept entry withholds nothing a fresh
fetch would have told the verifier.

Without a kept list, an origin that stops resolving leaves every signed receipt it issued
`unverifiable`, and one that changes hands and publishes a different list leaves them `contradicted`;
a verifier with no history cannot tell either from the genuine case (the LIMIT cases in
`vectors/attestation-kept.json`). That is deliberate: once nobody can speak for the origin, a verifier
with no history has no basis for saying which key was the issuer's. Re-derivation (L1) never depended on the origin
and keeps working.

**Integrity-only verification.** A verifier without the key list MAY verify against an embedded
`publicKey`, dispatching on that key's SPKI algorithm under the same rules (a `/3` receipt without
`keyId` is still `contradicted`). The result proves integrity only, MUST be reported as such, and is
never a statement of issuer identity.

*Rationale: `alg` inside the signed payload was raised by @0xsims (TenPrint, x402-foundation/x402#3234,
2026-10-14) with the ML-DSA-65 use case; the point that signing `alg` is not enough, because the
verifier must pick a primitive before it can check the signature, by @whawk46 the same day; the bounded
refetch and the fixed ML-DSA-65 mode and context by @whawk46 on 2026-10-16; the case of an origin that
stops resolving, which kept key lists answer, by @giskard09 (x402-foundation/x402#3304, 2026-10-21).*

### 6.4 Rebuilding the payload from a receipt (normative)

A verifier rebuilds the payload of §6 from the receipt with this table and nothing else. Each member has
exactly one source; there are no alternatives to try and no defaults beyond the ones written here.

| Payload member | Source in the receipt | Rule |
|---|---|---|
| `responseHash` | `responseHash` | string |
| `endpoint` | `endpoint` | string, exactly as in the receipt (the path the fixed point hashed) |
| `dataVintage` | `dataVintage` | string |
| `issuer` | `issuer.service` | `issuer` MUST be an object with a string `service`; `issuer.name` and `issuer.url` are not signed |
| `agentId` | `onChainAnchor.agentId` | JSON `null` when `onChainAnchor` is `null` or absent; otherwise `onChainAnchor` MUST be an object with a string `agentId` |
| `issuedAt` | `issuedAt` | the exact string, never parsed and re-serialized (`2026-11-18T04:00:00.000Z` and `2026-11-18T04:00:00Z` are different bytes) |
| `payloadVersion` | `signature.payloadVersion` | absent, null or `"GVP-Attestation/1"` = shape `/1`, and the member is omitted; `/2` and `/3` are copied; any other value is `unverifiable` |
| `fixedPointVersion` | `fixedPointVersion` | `/2` and `/3` only; no default (absent = `contradicted`) |
| `alg` | `signature.alg` | `/3` only; absent = `contradicted`. The verifier still takes the algorithm from the listed key (§6.3); a forged value fails the signature |

- A member of the wrong type, or a required member that is absent, is `contradicted`: a conformant
  issuer cannot have signed it. A shape the verifier does not implement is `unverifiable` (§6.3).
- The payload string is the canonical JSON (§2.2) of exactly these members; the signature is then checked
  under §6.1 and §6.3.
- `signature.signed` is an informational recipe an issuer MAY include. It is not signed and not the
  authority: this table is.
- A receipt whose `signature` is `null` or absent carries no attestation (L1 only). A verifier reports
  that it could not check one (`unverifiable`); a consumer that requires L2 rejects the receipt under
  its own policy.
- The JS and Python references implement this table as `receiptPayload(receipt)` /
  `receipt_payload(receipt)` and `verifyReceipt` / `verify_receipt`; `tools/spec-only-verify.mjs`
  implements it again from this text with no reference code. All three reach every case in
  `vectors/receipt.json`, which includes a paid mainnet receipt checked against its issuer's
  published key list.

*Rationale: raised by @giskard09 (x402-foundation/x402#2887, 2026-11-18), who verified a paid receipt end
to end and found that the mapping from receipt to payload had to be assumed.*

## 7. Revocation (errata path)

Reproducibility means a wrong answer, once issued, stays reproducibly wrong — so GVP needs an errata
channel. An issuer that discovers a defect (bad datum, formula error) affecting already-issued receipts
MUST publish a **revocation list**: a signed, append-only document naming the revoked `responseHash`
values. Schema: `schema/revocation-list.schema.json`.

```
{ "revocationListVersion": "GVP-Revocation/0.2",
  "issuer": <string>,
  "updatedAt": <RFC3339 string>,
  "revoked": [ { "responseHash": <string>, "reason": <string>, "revokedAt": <RFC3339>,
                 "supersededBy": <string|null> } ],
  "signature": { "alg": "Ed25519", "keyId": <string>, "publicKey": <b64>, "signature": <b64> } }
```

- **Location.** A verifier locates the list the way it locates the key list (§6.2), from context it
  already holds and never from a receipt field: for a paid HTTP response,
  `/.well-known/gvp-revocations.json` on the origin the verifier paid. An issuer that signs receipts
  SHOULD serve it there; an issuer with nothing revoked serves a signed list with an empty `revoked`
  array, which is valid and means nothing is revoked.
- **Signature.** The list is signed over the canonical JSON (§2.2) of the document with the `signature`
  member removed, by a key in the same origin's key list (§6.2), and checked key-first (§6.3): the key and
  its `alg` come from the list entry named by `keyId` (or, without `keyId`, matched by `publicKey`).
  The `revocationListVersion` member separates these bytes from every attestation payload signed by
  the same key.
- **Entries.** An entry with no `kind`, or `"kind": "responseHash"`, revokes the receipt answer with
  that `responseHash`. An entry with `"kind": "reportHash"` and a `reportHash` member revokes a signed
  report its issuer identifies by `reportHash`. A verifier matches only entries of the kind it checks.
  An entry with any other `kind` value, `null` included, or without its hash, makes the list malformed.
- It is **append-only**: an entry once listed MUST remain listed (monotonic), and `updatedAt` MUST NOT
  move backwards; consumers MAY cache the list and MUST treat an entry's disappearance as tampering.
  These two rules span fetches, so they are checked by a consumer that keeps earlier lists; the
  references check one fetched list at a time.
- **Outcomes.** Checking a hash ends in exactly one of `not-revoked` (the list verifies and has no
  matching entry), `revoked` (the list verifies and has one; cite `reason` and `supersededBy` when
  present) or `unverifiable` (the list cannot be fetched, is unsigned, is malformed, or does not verify).
  A list that does not verify never reads as `not-revoked`.
- A conformant verifier SHOULD check a receipt's `responseHash` against the issuer's current revocation
  list and report the status beside the §6.3 outcome; they are separate statements. Cases:
  `vectors/receipt.json` (`revocationCases`).

## 8. Conformance test suite

`vectors/canonicalization.json` holds the input fixed points; `vectors/expected.json` holds the
canonical-hash fixtures. `vectors/canonicalization-utf16.json` is a standalone canonicalizer vector
(member names sorted by UTF-16 code units, §2.2) that carries its own `canonical` bytes and `expectedHash`;
it is not an input to the generated fixtures. An implementation is **L1-conformant** iff it reproduces every `expectedHash`.
L2 conformance additionally requires reproducing the attestation vectors in `vectors/attestation.json`,
`vectors/attestation-v2.json` and `vectors/attestation-v3.json` (sign-and-verify round trips and a
cross-implementation verify), and reaching the expected outcome (§6.3) for every case in
`vectors/attestation-outcomes.json`, and, for every full receipt in `vectors/receipt.json`,
rebuild the payload by §6.4 byte for byte, reach the expected outcome and match `responseHashRederives`;
a verifier that checks revocation also reaches every `revocationCases` status (§7). A verifier that keeps key lists MUST also reach the expected
outcome, `keptAt` and discontinuity for every case in `vectors/attestation-kept.json`. A verifier that does not implement ML-DSA-65 MUST report
`unverifiable` for the ML-DSA-65 cases, and is conformant in doing so. The suite MUST pass in at least two
independent implementations; the repo ships JS (`ref/js`) and Python (`ref/py`) references that do.

### 8.1 Verifier conformance is a precondition for stating a finding (normative)

Sections 2.1.2 and 3 constrain **issuers**. This section constrains **verifiers**, because a verifier
that publishes findings is making accusations, and an accusation produced by a broken canonicalizer is
a defect in the verifier rather than in the artifact.

**A party MUST NOT state a finding that a `responseHash` fails to re-derive unless its own
canonicalizer, at the time of the finding, passes all of:**

1. **the L1 vectors** — reproduces every `expectedHash` in `vectors/expected.json` byte-for-byte;
2. **the JCS equivalence gate** — its canonical output is byte-identical to an *independent* RFC 8785
   implementation across the published probe set (this repo: `tools/check-jcs.mjs`, which covers key
   ordering including non-ASCII and shared-prefix keys, the ECMAScript number edge cases, `-0`,
   safe-integer bounds, raw UTF-8, emoji and surrogate pairs, control characters, unescaped solidus,
   and empty containers);
3. **the vectors of the rule set it is checking** — for `GVP-FixedPoint/2`, additionally
   `vectors/expected-v2.json`, including the `dataVintage` rejection cases (§2.1.3).

In this repository the three together are one command:

```bash
npm run verifier-precondition     # check-js (L1 vectors) + check-jcs (independent RFC 8785) + check-fixedpoint-2 (/2 + rejects)
```

A verifier that cannot demonstrate this MUST NOT publish the finding. It MAY report that it was unable
to verify, which is a statement about itself and not about the issuer — and those are different claims
that MUST NOT be conflated.

This excludes branch (3) of §2.1.2 **by construction rather than by assumption**. It is deliberately
cheap to satisfy: the vectors and both gates are published in this repository and run offline with no
network and no issuer cooperation, so the precondition costs a verifier one test run, not a
relationship with the party it is auditing.

*Rationale: raised by @seancrecord (scvd.store conformance desk, 2026-08-25), who observed that the
corrected §2.1.2 still reasoned in a world where the verifier's own arithmetic is correct, and that the
remedy is a precondition on issuing a finding rather than another branch inside one.*

## 9. Security considerations

- Recompute-trust is the security boundary; a signature attests issuance, never correctness (§1).
- The fixed point excludes timestamps precisely so it stays reproducible; attestation carries time.
- Reject non-finite numbers and over-deep nesting (§2) to keep hashing total and DoS-resistant.
- A signature over the issuer's *own embedded* key proves integrity, not identity — identity requires
  the issuer's independently-published key (§6).
- Every receipt field is unauthenticated until the signature checks, so none of them may choose how the
  signature is checked: the algorithm comes from the listed key, the key list from the origin the
  verifier paid, and a rewritten `keyId` or `alg` is `contradicted`, never `unverifiable` (§6.3).
  Key-list refetches are coalesced and floored so injected `keyId`s cannot become a fetch amplifier.
- A kept key list lets a verifier keep verifying an origin that no longer resolves, and pins the
  bindings it has seen, so a later controller of the domain cannot rebind a `keyId` without the
  verifier noticing. It never turns an absence into `contradicted` (§6.3). It also pins whatever its
  first fetch returned, so the key-list fetch SHOULD be made over HTTPS to the paid origin.
- Key compromise is outside the key list: receipts under a leaked key remain issuance by the holder of
  that key, and revocation (§7) is the remedy, per answer.
- Only the members in the §5 "Signed" class are covered by a signature. Treat every other member as the
  issuer's presentation, and take an on-chain registry from your own context, never from the receipt.
- Revocation is the only sanctioned way to walk back an issued answer; keep it signed and append-only
  (§7) so it cannot itself be used to silently rewrite history.
