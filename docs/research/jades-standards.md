# What the standards require of a JAdES signature at B-B and B-T

Resolves [#383](https://github.com/sgomez/rades/issues/383). Researched 2026-12-19 from the texts listed in [Sources](#sources).

**J** is TS 119 182-1 V1.2.1 (2024-07), **J1** its V1.1.1 (2021-03). **CIR** is Commission Implementing Regulation (EU) 2026/248. **A** is TS 119 312 V2.1.1 (2026-06). The **schema** is ETSI's `19182-jsonSchema.json` and its companions at tag `v1.2.1` on forge.etsi.org, which J makes normative (J §B.1). *Inference* marks what follows from the text but is not written in it.

## 1. The texts

- **J V1.2.1 is the latest.** The `deliver` folder of TS 119 182-1 holds only `01.01.01_60` and `01.02.01_60`. No part 2 exists: J's foreword only "foresees" one for extended signatures, and there is no `11918202` folder.
- **DSS 6.5.1 implements J.** It writes `iat` by default and `sigT` only on request, puts only `sigD` (and `b64`) in `crit`, and ships `19182-unprotected-jsonSchema-v1.2.1.json`.
- **The ETSI checker has both profiles**, V1.2.1 (default) and V1.1.1 (§9).
- **CIR Annex I names J V1.2.1** with one change, to §5.1.8 (§5). It applies from 2027-02-23 (CIR Art. 6).
- **An EN is on the way, not yet out.** ETSI's work programme lists EN 319 182-1 (work item `REN/ESI-0019182-1v131`, "EN Draft built on TS 119 182-1v1.2.1", scope "Fill the gap identified for EUDI Wallet"). Its status is "Start of EN Approval Procedure", with latest version 1.3.0 and cover date 2026-12-21. A public draft V1.2.4 (2026-06) sits in ETSI's docbox `Latest_Drafts`, behind a login, and was not read. The EN-approval vote that follows normally takes months, and the CIR cites the TS by version. So **the target stays J V1.2.1 plus the CIR**, and the EN is re-checked when it is published. **UNVERIFIED**: what the draft changes, the §5.1.8 (`x5c`) rewording included.

### What changed from J1 to J (J Annex F, §5.1.9 notes)

| Change | J1 | J |
| --- | --- | --- |
| Claimed signing time | `sigT` shall be present (Table 1 (a)) | `iat` (RFC 7519 NumericDate, whole seconds) shall be used from 2025-07-15; `sigT` shall not be put in new signatures, and validators shall still parse it (§5.1.11, §5.2.1) |
| `crit` | shall list every §5.2 signed header present | required only with `sigD`, and then lists `"sigD"`. J1 validators have to accept the shorter list (§5.1.9 notes 1–2) |
| `kid` content | shall be a base64 `IssuerSerial` | should be (§5.1.4) |
| `srCms`, `adoTst` cardinality | ≥ 1 | 0 or 1: a header is a member of an object, so it appears once. Several commitments and several tokens go inside it (Table 1 notes 5–6) |
| `sigD` schema | `pars` optional | `pars` and `mId` required |
| Validation data | `xVals`/`rVals`… | adds `anyValData` and `tstVD` as `validationVals`. Rewrites how `arcTst` is generated (B-LT/B-LTA only) |

Nothing of B-B or B-T changed beyond `iat`, `crit`, `kid` and the two cardinalities.

## 2. General structure (J §4)

- Every JAdES signed component goes in the **JWS Protected Header**.
- The **JWS Unprotected Header holds only `etsiU`**, a non-empty JSON array (J §4: "shall contain only one header parameter"). §5.3.1 softens this to "should be the only", but the unprotected schema has `"required": ["etsiU"]` and `"additionalProperties": false`, so anything else fails the schema.
- A signature with an unprotected header can only use the **JSON serialization**. Compact is enough for B-B with nothing in `etsiU`. B-T always needs JSON, because `sigTst` lives in `etsiU`.
- Payload **attached or detached**. Detached is one object, or several through `sigD`.
- In a baseline signature, every time-stamp container holds **only RFC 3161 tokens** (J §6.3).
- Header parameters of RFC 7515 and RFC 7797 that J does not profile may be present, 0 or 1 each (J §6.3).
- MD5 shall not be used. Algorithms should follow TS 119 312 (J §6.2.1).

## 3. Table 1 at B-B and B-T

Presence as J Table 1 states it, with the clauses that condition it. "\*" means "should not be incorporated" at that level (J §6.2.2 (5)).

| Row | B-B | B-T | Card. | What decides it |
| --- | --- | --- | --- | --- |
| `alg` | shall | shall | 1 | IANA-registered JWS identifier; should be one TS 119 312 recommends (§5.1.2) |
| `cty` | cond. | cond. | 0/1 | should not with `sigD` or when the payload implies its type; **shall not** when the payload is a countersigned signature (§5.1.3) |
| `kid` | may | may | 0/1 | should be base64 DER `IssuerSerial` (RFC 5035). Only a hint (§5.1.4) |
| `x5u` | may | may | 0/1 | a hint (§5.1.5) |
| `x5c` | cond. | cond. | 0/1 | signed header (§5.1.8); **shall be present under CIR** (§5) |
| `crit` | cond. | cond. | – | shall be present and list `"sigD"` when `sigD` is present (§5.1.9); shall list `"b64"` when `b64` is used (RFC 7797 §6) |
| Service: claimed signing time | **shall be provided** | **shall be provided** | – | |
| `iat` | cond. | cond. | 0/1 | **shall** be in new signatures from 2025-07-15 (Table 1 (a), §5.1.11) |
| `sigT` | cond. | cond. | 0/1 | **shall not** be in new signatures from 2025-07-15 (§5.2.1) |
| Service: signed reference to the signing certificate | cond. | cond. | 1 | at least one of `x5t#S256`, `x5c`, `sigX5ts`, `x5t#o` in the protected header (§5.1.7) |
| SPO `x5t#S256` | cond. | cond. | 0/1 | base64url SHA-256 of the DER certificate (RFC 7515 §4.1.8) |
| SPO `x5t#o` | cond. | cond. | 0/1 | `{digAlg, digVal}`, digest other than SHA-256, name from the IANA Named Information registry (§5.2.2.2) |
| SPO `sigX5ts` | cond. | cond. | 0/1 | ≥ 2 `x5t#o`, the signer's first (§5.2.2.3) |
| `sigD` | may | may | 0/1 | only with a **detached** payload (§5.2.8.1) |
| `srAts` | may | may | 0/1 | §5.2.5; never empty |
| `srCms` | may | may | 0/1 | §5.2.3 |
| `sigPl` | may | may | 0/1 | §5.2.4 |
| `sigPId` | may | may | 0/1 | §5.2.7 |
| `cSig` | may | may | ≥ 0 | in `etsiU` (§5.3.2) |
| `adoTst` | may | may | 0/1 | signed header, ≥ 1 token inside, no `canonAlg` (§5.2.6; Table 1 cites "5.3.3" by mistake) |
| `sigPSt` | cond. | cond. | 0/1 | only if `sigPId` has `digVal` (Table 1 (b)) |
| `sigTst` | \* | **shall** | B-B ≥ 0, B-T ≥ 1 | **one token per `sigTst`** (c); token made before the signing certificate expired or was revoked (d); several `sigTst` from several TSAs allowed (note 7) |
| `xVals`, `rVals`, `axVals`, `arVals`, `anyValData`, `tstVD` | \* | \* | | B-LT |
| `xRefs`, `rRefs`, `axRefs`, `arRefs`, `sigRTst`, `rfsTst` | \* | \* | | Annex A, shall not from B-LT |
| `arcTst` | \* | \* | | B-LTA |

Rules outside the table that a creator must still meet:

- **`x5t` (SHA-1 thumbprint) shall not be present** (§5.1.6), and the protected schema says `"not": {"required": ["x5t"]}`.
- The protected schema requires `alg`, at least one of the four certificate references, and **exactly one of `iat` and `sigT`** (`oneOf`). So the signing time is mandatory in practice, and both together fail the schema.
- `b64` is a signed header. It **shall be `false` with `HttpHeaders`** (§5.1.10, §5.2.8.2).
- `iat` has no fractional seconds (§5.1.11).

**A contradiction on certificate references.** §5.1.7 note 1 allows `x5t#S256` and `x5t#o` together. Table 1 gives the service cardinality 1, and DSS's baseline checker warns "one and only one of x5t#256, x5t#o, sigX5ts". *Inference*: one reference plus `x5c` satisfies both readings.

**A typo in Table 1 (a)**: "should include the iat … and should not include the iat". The text before 2025-07-15 meant `sigT` in the second half, as §5.2.1 says. It no longer matters.

### Value encodings that differ between components

| Component | Encoding | Source |
| --- | --- | --- |
| `x5c` entries | **base64, not base64url**, DER, signer first | RFC 7515 §4.1.6 |
| `x5t#S256` | base64url | RFC 7515 §4.1.8 |
| `x5t#o.digVal`, `sigPId.digVal`, `sigD.hashV` | text says base64url; schema says `"contentEncoding": "base64"` | §5.2.2.2, §5.2.7.1, §5.2.8.1 |
| `pkiOb.val`, `tstToken.val`, `srAts.certified` | base64 of DER | §5.4.2, §5.4.3.3, §5.2.5 |
| `sigPSt.sigPolDoc` | text says base64url; schema says base64 | §5.3.3 |
| `etsiU` elements, base64url mode | base64url of the element's JSON | §5.3.1 |

*Inference*: the text wins over the informative schema copies, and JSON Schema's `contentEncoding` is an annotation, not a check. Write base64url where the text says so. When reading, accept both alphabets for these fields.

## 4. Serializations, payloads and `sigD`

### Serializations (RFC 7515 §3, §7)

| Form | Holds | Forbids |
| --- | --- | --- |
| Compact | `protected.payload.signature` | an unprotected header, so no `etsiU`: B-B only, and no `cSig` or `sigPSt` |
| Flattened JSON | `payload`, `protected`, `header`, `signature` at the top | a `signatures` member |
| General JSON | `payload` + `signatures[]`, each with `protected`, `header`, `signature` | – |

- In JSON, the names in `protected` and `header` **must be disjoint** (RFC 7515 §7.2.1). Every signature in `signatures` signs the same payload, and the signature value is the one compact would give for the same protected header.
- **Detached** (RFC 7515 App. F): compact leaves the middle field empty, JSON deletes `payload`.

### `b64: false` (RFC 7797)

- **Signing input** is `ASCII(BASE64URL(UTF8(protected)) || '.') || payload` instead of `… '.' || BASE64URL(payload)` (§3).
- **`crit` must include `"b64"`** (§6). `b64` is protected only, and **has the same value in every signature of a general JSON** (§3).
- **Compact, attached**: the payload must not contain `.`, and only `%x20-2D` and `%x2F-7E` are safe (§5.2).
- **JSON, attached**: the payload must be UTF-8 that a JSON string can carry. The value signed is the string after unescaping (§5.3). So **arbitrary binary cannot be attached unencoded**: unencoded binary goes detached (§5.1).
- Some unencoded signatures cannot move between compact and JSON (§5).

### `sigD` (J §5.2.8)

- Signed header, **only with a detached payload**. At most one per protected header, though each signer of a general JSON may carry its own.
- `mId` and `pars` are required. **References are not chained**: only the objects `pars` names contribute.
- `ctys`, when present, has as many entries as `pars`, with `""` where the type is implied or the object is a countersigned signature.
- `crit` must list `"sigD"`.

| Mechanism (`mId`) | `pars` | `hashM`/`hashV` | `ctys` | Payload that is signed |
| --- | --- | --- | --- | --- |
| `http://uri.etsi.org/19182/HttpHeaders` | lowercase HTTP header names, plus `(request target)` and `(response status)` | **forbidden** | **forbidden** | the headers as `name: value`, joined by `\n` (draft-cavage-http-signatures-10 §2.3); the body enters through the RFC 3230 `Digest` header. **`b64` shall be `false`** |
| `…/ObjectIdByURI` | URI-references (locators) | **forbidden** | may | each object's octets, base64url'd first unless `b64:false`, concatenated in order |
| `…/ObjectIdByURIHash` | URI-references | **required**; `hashM` an RFC 7518 hash name; each `hashV` = base64url digest of the object (`b64:false`) or of its base64url form (otherwise) | may | **empty**: the digests in the signed `sigD` sign the objects indirectly |

- Relative references resolve against a default base HTTP URI. Validators shall support dereferencing `http` (§5.2.8.3.1).
- `adoTst` (and later `arcTst`) never stamp the digests: they stamp the objects' bytes as `ObjectIdByURI` would build them, or the HTTP body itself for `Digest` (§5.2.6, §5.3.6.2.3).
- Without `sigD`, how a detached payload is retrieved is out of J's scope (§5.2.6).
- DSS also knows the pre-publication URIs `http://uri.etsi.org/19152/ObjectIdByURI` and `…/ObjectIdByURIHash`, for reading.
- *Inference*: RFC 3230 has been obsoleted by RFC 9530 (Digest Fields), which J does not cite.

## 5. CIR 2026/248 Annex I

- Annex I lists "JAdES ETSI TS 119 182-1 V1.2.1 (2024-07)" with one adaptation. §5.1.8 is replaced: **`x5c` "shall be present in the JAdES signature, either as a signed or unsigned header parameter"**, with RFC 7515 §4.1.6 semantics and syntax.
- Articles 1(1) and 3(1) (public bodies shall recognise Annex I signatures and seals) apply **from 2027-02-23**.
- Annex II (signatures created before 2028-02-23) lists only TS 103 171–174, so no JAdES.
- The CIR fixes no level.
- **An unsigned `x5c` cannot be written conformantly.** J §4 and the unprotected schema allow only `etsiU` in the unprotected header. `etsiUClearInstance` has no `x5c` member, though `maxProperties: 1` without `additionalProperties: false` lets one through the schema. The CIR replaced only §5.1.8, not §4. DSS offers all three placements (protected header by default, unprotected header, `etsiU`). *Inference*: only a **signed `x5c`** satisfies the CIR and J together.

## 6. Algorithms

J §5.1.2: `alg` shall be in the IANA JWS registry, and should be one TS 119 312 recommends. J cites TS 119 312 V1.3.1, dated. A, the current version, has no JWA identifiers (its §10 gives OIDs and XML URIs only), so the set is the overlap.

| `alg` | Scheme (RFC 7518 / 8037 / 9864) | A status | DSS 6.5.1 |
| --- | --- | --- | --- |
| `RS256`/`RS384`/`RS512` | RSASSA-PKCS1-v1_5, key ≥ 2048 | **L** (legacy). Keys of 1900–2999 bits L[2026]: no new certificates after 2026-12-31 (A §8.4) | yes |
| `PS256`/`PS384`/`PS512` | RSASSA-PSS, MGF1 with the same hash, **salt = hash length** (RFC 7518 §3.5) | R | yes |
| `ES256`/`ES384`/`ES512` | ECDSA **bound to P-256/SHA-256, P-384/SHA-384, P-521/SHA-512**; signature is **R‖S fixed length (64/96/132 octets), not DER** (RFC 7518 §3.4) | R (curves A Table 3) | yes |
| `EdDSA` | Ed25519 or Ed448, curve taken from the key (RFC 8037 §3.1). **IANA status Deprecated** since RFC 9864 (2025-10) | R (A §6.2.2.4) | **Ed25519 only** |
| `Ed25519`, `Ed448` | fully specified (RFC 9864) | R | no |
| `ES256K`, `ML-DSA-*` | secp256k1 (RFC 8812); ML-DSA (RFC 9964) | not in A Table 3 / R | no |
| `HS*`, `none` | MAC, no signature | not signatures | – |

- **No JWA identifier exists** for brainpool curves, SHA-3 digests, ECDSA with a hash its curve is not bound to, DSA or EC-SDSA. Those A suites cannot be JAdES.
- *Inference*, for rades: the signer returns an ECDSA value as DER `ECDSA-Sig-Value` (`SignatureAlgorithm::Ecdsa`), so JAdES has to convert it to R‖S. `SignatureAlgorithm` has no EdDSA yet (A-07).
- For EdDSA (A-07), `EdDSA` is what DSS reads, and it is still registered, so J's rule holds. `Ed25519` is the identifier IANA now prefers, and DSS does not know it.

## 7. `etsiU`: encoding and canonical form

J §5.3.1, §5.4.3.3, §5.3.4, §5.3.6.2:

- Each element is an object with **exactly one member**, the component (`{"sigTst": {...}}`). It is written either **clear** (the object itself) or **base64url** (a string, the base64url of that object's JSON).
- **One mode per array**: all clear or all base64url. J is "neutral about which alternative should be used" (note 5). `b64` does not affect it (note 6).
- **New elements are appended at the end**, so order is creation order.
- **Clear mode**: every `tstContainer` **shall carry `canonAlg`, except `sigTst`**. Base64url mode: none shall.
- **`sigTst` imprint = the base64url JWS Signature Value**, the `signature` string itself, with no `canonAlg`. Nothing in `etsiU` is hashed at B-T.
- **Canonicalization matters only from `arcTst`** (B-LTA) and in Annex A's `sigRTst`/`rfsTst`. Clear mode hashes each earlier element after `canonAlg`. Base64url mode concatenates the strings as they are (§5.3.6.2.3–4).
- **No JSON canonicalization algorithm is named.** J §4 note 5: none "formally adopted by any standardization organization", so `canonAlg` is a placeholder. DSS 6.5.1 accepts a canonicalization method and drops it (`setCanonicalizationMethod` is a `TODO`).
- DSS writes base64url by default (`base64UrlEncodedEtsiUComponents = true`).

So **at B-B and B-T, clear JSON needs no canonical form**, and a clear B-T signature is fully specified. The canonical-form question exists only for B-LTA, where clear mode is underspecified today. *Inference*: a signature written in base64url mode never meets it.

## 8. Co-signing (O-04), countersigning (O-10) and B-T (O-11)

### Must stay untouched

Any of these changes breaks the signature:

- each signature's `protected` string;
- its `signature` string;
- the payload: the octets that are signed, and for `b64:false` the unescaped value of the JSON string.

**Changing serialization signs nothing new.** Compact to flattened, or flattened to general, keeps the three strings, because the signing input is the same (RFC 7515 §7.2.1).

*Inference*: when rewriting, also keep each existing `etsiU` element's bytes, and the raw `payload` string. In base64url mode that costs nothing. In clear mode without `canonAlg`, a later `arcTst` hashes those bytes as they stand (§5.4.3.3 last paragraph).

### Co-signing (O-04)

- Add an element to `signatures` in a general JSON. A compact or flattened signature becomes general first.
- Same payload. **Same `b64` in every signature** (RFC 7797 §3). Each signer has its own protected header, and so its own `sigD` (J §5.2.8.1 note 1).
- Detached: the co-signer needs the detached data.

### Countersigning (O-10, `cSig`)

- `cSig` holds one JWS or JAdES signature over the **JWS Signature Value of the signature it sits in**. It is appended to that signature's `etsiU` (§5.3.2), in any serialization (the `rfc7515.json#/definitions/jws` schema takes compact, flattened or general).
- The countersignature carries no `cty` (§5.1.3). Chains go through a `cSig` inside the `cSig`.
- J does not say whether the payload is the raw signature octets or the base64url string. DSS signs the raw octets.
- Adding a `cSig` changes only that signature's `etsiU`.

### B-T (O-11)

- Append a `sigTst` holding **one token** whose imprint is the hash of the `signature` string's ASCII.
- Use the same `etsiU` mode as the elements already there. Clear mode adds no `canonAlg` to `sigTst`.
- A signature that already has a `sigTst` may get another, from another TSA (note 7).
- In a general JSON, augment one `signatures` entry and copy the others byte for byte.
- A compact signature becomes flattened JSON to gain a `header`. Section 4 says when an unencoded payload cannot be carried across.
- **Don'ts**: no `canonAlg` in `sigTst`, and no mixing modes in one `etsiU`.

## 9. The ETSI Signatures Conformance Checker

Read from the portal's JavaScript bundle (`/js/app.dbab8110.js`); the portal needs login, and no run was made:

- It has a **JAdES checker**: "JSON Advanced Electronic Signatures, JWS JSON serialization, unencoded payloads, and JSON timestamp v[alidation]".
- **Profiles**: "ETSI TS 119 182-1 v1.2.1 … (Latest release)", the default, and "v1.1.1 … (Initial baseline)".
- **Upload**: one file, `.json` or `.html`.
- **Conditions**: "Supports JWS Compact Serialization and JWS JSON Serialization (Flattened and General)". "Qualifying Headers: Checks `sigT`, `x5t#S256`, `sigD` (detached payload mechanics), and timestamp objects".
- **Reports**: Full Report, Errors & Warnings, and Trace on Message Imprints. No XML raw output for JAdES.

**UNVERIFIED**: how it takes a detached payload, since the upload form has one file field. Also whether a compact signature has to be wrapped in `.json`, and whether the V1.2.1 profile accepts `iat` without `sigT` (its "checks `sigT`" text leaves that open).

## 10. What older or foreign signatures carry and rades does not create

Read, never written:

- `sigT`;
- `crit` listing every JAdES signed header (J1);
- J1's ≥ 1 `srCms`/`adoTst` (they cannot actually repeat in an object);
- `x5c` in the unprotected header or in `etsiU`;
- `etsiU` in clear mode;
- the `19152` `sigD` URIs;
- `EdDSA` with Ed448, and `Ed25519`/`Ed448`;
- base64 (not base64url) digests.

The `kid`, `x5u` and Annex A references are read as hints or raw.

## 11. Faults when reading: what the standards say

J defines conformance, not reader behaviour: creation, augmentation and validation procedures are out of its scope (J §1). So a fault is either a JWS error, which RFC 7515 settles, or a non-conformant JAdES that is still a JWS.

| Fault | Standard | Strength |
| --- | --- | --- |
| `crit` names a parameter the reader does not understand | "the JWS is invalid" | RFC 7515 §4.1.11, §5.2 step 5 (MUST) |
| `crit` empty, with duplicates, naming an absent parameter or one RFC 7515/7518 defines | producers MUST NOT; recipients **MAY** consider the JWS invalid | RFC 7515 §4.1.11 |
| `crit` in the unprotected header | MUST occur only in the protected header | RFC 7515 §4.1.11 |
| `sigD` present, `crit` missing or without `"sigD"` | not conformant JAdES | J §5.1.9 (shall) |
| `b64` present, `crit` without `"b64"` | MUST be included | RFC 7797 §6 |
| Duplicate header names, or a name in both `protected` and `header` | parsers MUST reject, or keep only the lexically last member; the two sets MUST be disjoint | RFC 7515 §4, §5.2 step 4, §7.2.1 |
| `etsiU` mixing clear and base64url elements | not conformant | J §5.3.1 (shall not) |
| `etsiU` not an array, or empty | not conformant; the schema says `"type": "array"`, `"minItems": 1` | J §5.3.1 (shall) |
| An `etsiU` element with zero or several members | not conformant (`minProperties`/`maxProperties` 1) | schema |
| Anything besides `etsiU` in the unprotected header | should not (§5.3.1); shall not (§4) and the schema | J |
| `x5t` present, or neither `iat` nor `sigT`, or both | not conformant | J §5.1.6; protected schema |

*Inference*: rades refuses the RFC 7515 MUST cases, as any JWS reader has to. It reads the J faults but refuses to co-sign, countersign or augment them, because each of those operations writes under a rule the fault breaks: appending to a mixed `etsiU`, say. `crit` faults that only "MAY" invalidate are read.

## 12. Optional items with no standard-side pull

- **`HttpHeaders`**: `sigD` is "may" at every level, and J ranks none of its three mechanisms above the others (§5.2.8.1). Nothing requires it at B-B or B-T. CIR is silent.
- **Ed448**: TS 119 312 recommends EdDSA, Ed448 included (A §6.2.2.4), but neither J nor CIR requires any particular algorithm. A creator that offers Ed25519 alone conforms.
- **`kid` and `x5u` next to `x5c`**: "may" at every level (Table 1), **neither required nor discouraged**. `kid` "shall be used as a hint" when other parameters reference or carry the signing certificate, and its content should be a base64 DER `IssuerSerial` (§5.1.4). `x5u` "shall be used as a hint" (§5.1.5). The "should not include `kid`" and "shall not include `x5u`" of Table 1 (f, g) apply to the references inside `xRefs`/`axRefs` (Annex A), not to these headers.

## Recommendation

1. **J V1.2.1 with CIR's adaptation is the target.** J1 forms are read, not created.
2. **Protected header of every signature**:
   - `alg` and `iat` always; no `sigT` and no `x5t`;
   - **`x5c` always, signed**, the chain as the caller gives it, signer first;
   - **one certificate reference, `x5t#S256`**, or `x5t#o` when the caller asks for another digest;
   - `crit` only for `sigD` and `b64`, and listing only those;
   - no `x5u`: it is a hint to fetch from, and no consumer asks for it;
   - optional: `kid`, only when the caller asks, and then always as base64 `IssuerSerial`; `cty`; and the optional attributes already done for CAdES and XAdES (`sigPId`, `srCms`, `sigPl`, `srAts` claimed, `adoTst`).
3. **Serializations**: create all three. Compact only at B-B with nothing in `etsiU`. Co-signing yields general JSON, and B-T on a compact signature yields flattened.
4. **Payloads**: attached, detached, `b64:false`. Unencoded attached is refused where RFC 7797 §5 forbids it (`.` in compact, non-UTF-8 in JSON). `sigD` with `ObjectIdByURI` and `ObjectIdByURIHash`: the caller supplies each object's bytes with its URI, and rades never dereferences.
5. **`etsiU` written in base64url mode.** Clear mode is read, and augmented in its own mode at B-T. Nothing at B-B or B-T needs a JSON canonical form.
6. **B-T** appends one `sigTst` per token over the `signature` string. **O-04, O-10 and O-11 append only**: `protected`, `signature`, the payload, other signatures and earlier `etsiU` elements are kept byte for byte.
7. **`cSig`** over the raw signature octets, as DSS reads it, with no `cty`.
8. **Algorithms**: `PS*`, `ES*` (DER from the signer converted to R‖S, curve and hash bound as JWA says), `RS*`. **`EdDSA` for Ed25519** (A-07), the identifier DSS reads. Reading also accepts `Ed25519`.
9. **Reading faults**, as §11 lists them:
   - refused: the RFC 7515 MUST cases (unknown `crit` name, duplicate or overlapping names, `crit` outside the protected header);
   - read, and refused for co-signing, countersigning or augmenting: J's faults (mixed or non-array `etsiU`, `sigD` without `crit`, extra unprotected headers).
10. **The scope list** is J Table 1: every B-B/B-T row above in or excluded by name, plus the mechanisms and modes named here.

### Alternatives rejected

- **`sigT`**, or `sigT` with `iat`: forbidden since 2025-07-15, and the schema's `oneOf` rejects both together.
- **J1's full `crit` list**: J dropped it, and plain JWS libraries reject unknown critical names.
- **Unsigned `x5c`** (unprotected header or `etsiU`): CIR allows it, but J §4 and the schema do not.
- **No `x5c`**: excluded from the EU public sector from 2027-02-23.
- **Clear `etsiU` by default**: no standard canonicalization exists for B-LTA, and DSS ignores `canonAlg`.
- **Mixed `etsiU` modes**: forbidden.
- **`sigD` with an attached payload**: forbidden.
- **`HttpHeaders` creation**: it signs HTTP messages, not documents. No consumer needs it, it depends on draft-cavage and on RFC 3230's obsolete `Digest` header, and stamping it needs special processing of that header. Read and kept raw.
- **Dereferencing URIs on signing**: same as XAdES, the caller supplies the bytes.
- **`Ed25519`/`Ed448` as `alg`, and Ed448**: DSS 6.5.1 validates neither, so there is no oracle.
- **Brainpool, SHA-3, `ES256K`, ML-DSA, `HS*`**: no JWA identifier, or not a signature in TS 119 312's sense, or no consumer.
- **Serializing a co-signature or B-T by re-encoding the JSON**: re-escaping changes bytes nobody asked to change.

### For the maintainer

- `HttpHeaders`: excluded as recommended, or created from caller-given headers (DSS can be the oracle).
- Co-signing a signature with `sigD`: copy the first signer's `sigD`, or let each signer choose. J allows either.
- `cSig` payload: raw octets (DSS) or the base64url string. J is silent. Follow DSS unless the checker says otherwise.
- `EdDSA` against `Ed25519` as the written identifier, once DSS learns RFC 9864.

### UNVERIFIED

- What draft EN 319 182-1 V1.2.4 / V1.3.0 changes for B-B and B-T. Re-read when it is published.
- How the conformance checker takes detached payloads and compact input, and whether its V1.2.1 profile accepts `iat` alone. Read from its UI bundle, not run.
- Whether `x5t#o` together with `x5t#S256` passes the checker: J's note allows it, Table 1 and DSS do not.
- Whether the ETSI JAdES Plugtests (2021) produced public cases. None are published in `deliver` (C-11).

## Sources

- [TS 119 182-1 V1.2.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11918201/01.02.01_60/ts_11918201v010201p.pdf) and [V1.1.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11918201/01.01.01_60/ts_11918201v010101p.pdf); the [folder listing](https://www.etsi.org/deliver/etsi_ts/119100_119199/11918201/) holds no later version
- JSON schemas at forge.etsi.org, tag `v1.2.1`: [`19182-jsonSchema.json`](https://forge.etsi.org/rep/esi/x19_182_JAdES/raw/v1.2.1/19182-jsonSchema.json), [`19182-protected-jsonSchema.json`](https://forge.etsi.org/rep/esi/x19_182_JAdES/raw/v1.2.1/19182-protected-jsonSchema.json), [`19182-unprotected-jsonSchema.json`](https://forge.etsi.org/rep/esi/x19_182_JAdES/raw/v1.2.1/19182-unprotected-jsonSchema.json), [`rfcs/rfc7515.json`](https://forge.etsi.org/rep/esi/x19_182_JAdES/raw/v1.2.1/rfcs/rfc7515.json)
- [ETSI work item `REN/ESI-0019182-1v131`](https://portal.etsi.org/webapp/WorkProgram/Report_WorkItem.asp?WKI_ID=74930) (EN 319 182-1), read 2026-12-19; [draft V1.2.4](https://docbox.etsi.org/ESI/Open/Latest_Drafts/ETSI%20DRAFT%20EN_319_182-1v1.2.4-public.pdf), behind a login, not read
- [TS 119 312 V2.1.1](https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/02.01.01_60/ts_119312v020101p.pdf), Tables 1–4, §6.2.2, §8.4, §10
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) §3, §4.1.6–4.1.11, §7.2, App. F; [RFC 7797](https://www.rfc-editor.org/rfc/rfc7797) §3, §5, §6; [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) §3.3–3.5; [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037) §3.1; [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864) §4.1; [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) §2, §4.1.6
- [IANA JOSE registries](https://www.iana.org/assignments/jose/jose.xhtml), read 2026-12-19: algorithm statuses. None of J's header parameters is registered, despite J Annex E.
- [CIR 2026/248](http://data.europa.eu/eli/reg_impl/2026/248/oj), Art. 1, 3, 6, Annexes I and II, read in the [Spanish OJ text on boe.es](https://www.boe.es/doue/2026/248/L00001-00007.pdf) because EUR-Lex blocks automated fetching; the quotes are translated back
- [ETSI Signatures Conformance Checker](https://signatures-conformance-checker.etsi.org/pub/index.php), its JavaScript bundle
- DSS 6.5.1 (`dss-jades`, `specs-jades`, `dss-enumerations`), read for which version and choices it implements; nothing copied
