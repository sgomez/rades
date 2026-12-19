# DSS's JAdES cases and files: coverage and JSON constructs

Resolves [#385](https://github.com/sgomez/rades/issues/385), for the map [#382](https://github.com/sgomez/rades/issues/382). Measured 2026-12-19 on a checkout of DSS at tag 6.5.1, the version the oracles use.

DSS is LGPL and its files may hold real certificates, so this note has totals, reasons and cases in our own words only. Its files are not named here.

## Method

- **Corpus**: every tracked file under `dss-jades/src/test`: 294 Java files and 71 resources, all distinct by SHA-256.
- **Files**: a throwaway script told each resource's serialization apart (three base64url parts, or a JSON object with `signatures` or `protected`), decoded every protected header and every `etsiU` component, and ran a strict RFC 8259 scanner over the outer JSON, each protected header and each `etsiU` component, reporting duplicate members, escapes, numbers, literals, whitespace, BOM, non-UTF-8 and non-ASCII. It also checked every base64url value for padding, the standard alphabet and non-canonical trailing bits. Levels come from the `etsiU` components (`sigTst` T; `xVals`, `rVals`, `tstVD` LT; `arcTst` LTA).
- **Cases**: the Java files sorted by package, class name, and the levels, serializations, `sigD` mechanisms, `b64` and algorithms they set, plus the errors they expect; doubtful ones read by hand. A file counts once, by its main purpose.
- **Behaviour** read in `src/main`: `JAdESSignatureParameters` (defaults), `JWSCompactSerializationParser`, `JWSJsonSerializationParser`, `JAdESBaselineRequirementsChecker`, `JAdESTimestampMessageDigestBuilder`, and `SignatureAlgorithm` in `dss-enumerations` (the JWA table).

## Test files

71 resources: 61 JWS, 2 other JSON (a payload and a malformed serialization), 4 HTML pages (detached payloads), 1 image, 1 DER policy, 2 evidence records.

### Serializations and levels

| Serialization | Files | Signatures |
| --- | --- | --- |
| Compact | 31 | 31 |
| Flattened JSON | 16 | 16 |
| General JSON | 14 | 15 (11 with one, 2 with two, 1 with none) |

| Level by file | Files |
| --- | --- |
| B | 42 |
| T | 7, plus 1 with two T signatures |
| T plus non-baseline `sigRTst` / `rfsTst` and `xRefs` | 2 |
| LT | 2 |
| LTA | 6, plus 1 with an LT and an LTA signature |
| No signature | 1 |

**49 files are B-B or B-T**: the ones this spec must read. Compact 31, general 10, flattened 8; B 42, T 7. Only 12 of them are plain signatures. The other 37 probe a defect or an edge on purpose:

- **`crit` handling** (14, DSS-2620): missing, empty, a string instead of an array, a wrong entry type, duplicate entries, extra or forbidden entries (`etsiU`, registered headers), `b64` left out, and the JWT claims `exp` and `nbf` in and out of `crit`.
- **Structure** (8): a duplicate member in the protected header, an extra member at the top or in a signature entry, a payload that is not a string, `etsiU` as a string instead of an array, `etsiU` mixing base64url and clear components, a malformed `x5c`, a trailing line break after a compact JWS.
- **Integrity** (12): an altered payload, broken signature or countersignature time stamps, a countersignature moved onto another signature, time stamps copied from another signature, two `sigTst`, an unknown or mismatching `alg`, a policy digest algorithm that is not one.
- **Signing time and certificate references** (3): no signing time, both `iat` and `sigT`, several signing certificate references.

### Payload and `sigD`

- Payload attached in 44 of the 49, empty in 4 (detached compact), absent in 1 (detached flattened).
- `sigD` in 5: `ObjectIdByURIHash` 4, `ObjectIdByURI` 1. Two of them carry percent-encoded names in `pars`. No file uses `HttpHeaders`.
- `b64` in 2: `false` in 1 (detached by URI hash), `true` in 1 (without `b64` in `crit`, a defect).

### Headers

Over the 62 signatures with a protected header:

| Header | Signatures |
| --- | --- |
| `alg`, `kid`, `typ` | 62 |
| `x5c` | 61 |
| `x5t#S256` | 57 |
| `x5t#o` / `sigX5ts` | 4 / 1 |
| `crit` | 57 |
| `sigT` | 57 |
| `iat` | 5 (1 with `sigT` too) |
| `cty` | 53: `json` 47, `text/xml` 4, `text/plain` 2 |
| `sigPId` | 7 (2 with `digPSp`) |
| `srCms`, `sigPl` | 5 each |
| `sigD` | 5 |
| `adoTst` | 2 |
| `srAts` | 1 |
| `exp`, `nbf`, `b64` | 2 each |

`typ` is `jose` on compact, `jose+json` on JSON, and `application/jose` once. `kid` is present everywhere: DSS writes it by default.

**`sigT` is in 55 of the 61 files**, `iat` in 5: the corpus predates TS 119 182-1's move to `iat`. DSS 6.5.1 creates `iat` by default (`JAdESSigningTimeType.IAT`) and its baseline checker warns on `sigT` in a signature claiming a time from 2025-07-15. Reading `sigT` is mandatory to read DSS's files; creating it is not.

### `etsiU`

25 signatures carry an unprotected header, and it only ever holds `etsiU`: base64url components 21, clear JSON 2, mixed 1 (a defect), a string instead of an array 1 (a defect). Components found: `sigTst` 19 (always `tstTokens` with `val` only), `xVals` 10, `rVals` 9, `arcTst` 7, `cSig` 4, `sigRTst` 2, `rfsTst` 2, `xRefs`, `rRefs`, `axRefs` 2 each, `tstVD` 1, `sigPSt` 1.

The 4 `cSig` hold the countersignature as a compact string in 2 and as a flattened JSON object in 2.

DSS's time stamps hash a base64url component as the string found, and the signature time stamp covers the base64url signature value. A clear component is serialized again with `JSONValue.toJSONString`, with a `TODO` saying canonicalization is not supported. That only touches `arcTst` and the X time stamps; **B-T needs no canonical form**.

### JSON constructs a strict parser could refuse

| Construct | Where | Files |
| --- | --- | --- |
| Duplicate member | protected header (`sigT` twice) | 1, refused by DSS too |
| Whitespace between tokens | outer JSON | 5 (4 pretty-printed) |
| | protected header, with CRLF | 1 (the duplicate one) |
| | base64url `etsiU` components, 2 with CR | 7 |
| Trailing line break after a compact JWS | | 1, accepted by DSS with a warning |
| Numbers | protected header (`iat`, `exp`, `nbf`, a policy qualifier) | 6, all non-negative integers below 2^53 |
| `true` / `false` | protected header | 3 / 1 |
| Extra member unknown to RFC 7515 | top level of a flattened JWS, a signature entry | 2 |
| Payload not a string | | 1 |
| Escapes (`\uXXXX`, `\/`, any other) | anywhere | **0** |
| Non-ASCII characters, non-UTF-8, BOM | anywhere | **0** |
| Fractions, exponents, negatives, large integers | anywhere | **0** |
| Base64url padding, standard alphabet, non-canonical trailing bits | any base64url value | **0** |

DSS parses JSON with jose4j, which refuses duplicate members ("An entry for 'sigT' already exists", the message a test expects). Its compact parser accepts trailing CR and LF only, and in the payload part, with `b64` false, any URL-safe byte.

### Algorithms in the files

`RS256` 56 signatures (53 with 2048-bit keys, 3 with 3072), `RS512` 4, `ES256` 1, and an OID in `alg` once (a defect). The countersignatures add `RS256` 2 and `ES256` 2. ECDSA values are the JWA's raw `r || s`, 64 bytes. No file has `PS*`, `ES384`, `ES512` or `EdDSA`.

## Creation cases

| Reason | Files |
| --- | --- |
| **In scope, B-B or B-T creation** | **117** |
| **In scope, reading** | **49** |
| B-LT and B-LTA (also every augmentation to LT or LTA, X time stamps, MGF1 and PSS cases run at LTA) | 76 |
| Validation: trust, revocation, expiry, POE, unique identifiers | 15 |
| DSS internals: base classes, its JSON utilities and converter, atomic methods, parameter reuse, identifier providers, the document extender API, service-level parameter checks | 27 |
| QWAC 2 TLS certificate binding | 6 |
| Evidence records | 2 |
| JWS without certificates, not AdES | 2 |
| Total | 294 |

### In scope, creation (117)

| Group | Files | Notes |
| --- | --- | --- |
| Detached, `sigD`, `b64:false` | 32 | `ObjectIdByURIHash` 13, `ObjectIdByURI` 10, `HttpHeaders` 4, no `sigD` 2, attached `b64:false` 2, several documents attached (refused) 1; several files, names with special characters, missing, null or wrong names, a digest-only document |
| Policy, commitment, roles, assertions, content time stamp | 16 | `sigPId` with qualifiers and with `digPSp`, a local policy URI, the policy store (`sigPSt`), `srCms` with qualifiers and custom types, `srAts` claimed and signed assertions, `adoTst` |
| Certificate headers | 14 | `x5c` in the protected header, the unprotected header or `etsiU`; no chain; `kid` default, custom or absent; `x5u` |
| Algorithms | 13 | RSA PKCS#1 v1.5, RSASSA-PSS, ECDSA, Ed25519, Ed448, SHA-512; SHA-1 refused |
| Countersignatures (`cSig`) | 12 | one, two, nested, in a row, on a detached or `b64:false` signature, with a content time stamp, in clear `etsiU`; on a compact JWS or a JSON that is not a signature, refused |
| Co-signing | 7 | two or three signatures, over different files, detached, `b64:false` |
| Augmentation to B-T | 6 | B to T, T to T, compact B to T refused, B and higher levels refused, no signature found |
| Signing time | 4 | `iat` default, `sigT` before and after its obsolescence date |
| Input refusals | 4 | wrong payload type, extra members, a JSON that is not a JWS |
| Serializations and B-T | 6 | compact, flattened and general at B; flattened at T; T with clear `etsiU` |
| Baseline requirement checks | 3 | compact and general at B, general at T |

DSS's serialization default is compact (58 cases leave it so). Other defaults: attached payload base64url-encoded, `x5c` in the protected header with the chain, `kid` written, `etsiU` components base64url, `iat` as signing time. A detached signature needs a `sigD` mechanism chosen explicitly.

**The refusals DSS's cases expect**, the checks our spec needs too:

- Compact cannot hold an unprotected header: `x5c` in the unprotected header or `etsiU`, countersigning, a policy store or augmentation all need a JSON serialization. DSS converts a compact JWS to JSON on augmentation when told to and refuses otherwise.
- Co-signing needs general JSON: DSS refuses it on compact and flattened, and when the new signature's `b64` differs from the others' (RFC 7797).
- `b64:false` with an attached payload needs URL-safe content in compact; `HttpHeaders` only works with `b64:false`.
- A content time stamp needs the content, not only its digest; several documents need detached packaging; `sigD` by URI needs names.
- Co-signing a JWS DSS finds invalid against RFC 7515 (extra member, wrong payload type) is refused.
- Augmenting a signature already at the level or above is refused or skipped, by configuration.

### In scope, reading (49)

The tests behind the 49 B-B or B-T files above: 14 on `crit` (DSS-2620) and 35 on the rest (structure, integrity, signing time, detached content by URI and by hash with percent-encoded names, policy forms, several certificate references, an unsupported algorithm). Validating belongs to M13; the spec needs only what each says rades must open, list, keep raw or refuse.

### Algorithms in the cases

DSS maps JWA names in `SignatureAlgorithm`: `RS256/384/512`, `PS256/384/512`, `ES256/384/512` and `EdDSA` for both Ed25519 and Ed448 (`HS*` too, which no AdES uses). The default signer is RSA with SHA-256; 13 cases switch to PSS, ECDSA (DSS's plain-ECDSA tokens produce the same JWS value), Ed25519, Ed448 or SHA-512. SHA-1 has no JWA name and is refused.

## Recommendation

- **Parser**: full RFC 8259, private (ADR-0001): whitespace anywhere, CRLF included; every escape, surrogate pairs checked; numbers kept as their text, read as integers where a header needs one. **Refuse** duplicate members (DSS refuses them too), invalid UTF-8, a BOM, and leading or trailing bytes, except CR and LF after a compact JWS. The corpus never escapes, so escapes and non-ASCII come from our own cases.
- **Keep the bytes**: hash and verify the protected header and each base64url `etsiU` component as found, never serialized again. Unknown members and unknown `etsiU` components are kept raw and reported, not refused (RFC 7515 §7.2.1 says to ignore what is not understood); co-signing or augmenting such a JWS copies them byte for byte.
- **Base64url**: strict, unpadded, URL alphabet only, canonical trailing bits. The corpus breaks none of it.
- **Creation**: `iat`, never `sigT`; `x5c` in the protected header; base64url `etsiU` components only; general JSON for co-signing, and JSON (flattened or general) for anything with an unprotected header. Clear `etsiU` is read, not created: DSS itself has no canonical form for it.
- **Reading**: `sigT`, clear and base64url `etsiU`, `x5t#o` and `sigX5ts`, the compact countersignature in `cSig` and the JSON one. Mixed `etsiU`, `etsiU` not an array, and `crit` faults are errors or deviations, as #383 rules.
- **`sigD`**: `ObjectIdByURIHash` and `ObjectIdByURI` in, as DSS's corpus and most cases use them. `HttpHeaders` is out unless #383 finds a reason: no file carries it and it is a profile for HTTP messages.
- **Algorithms for the trial**: `RS256`, `RS512`, `ES256` with raw values, `PS256` and `EdDSA` (Ed25519); Ed448 waits on A-07.
- **The trial** (#387) runs over all 61 JWS files: the 49 B-B and B-T ones must open or fail with the reason each test expects, and the other 12 (above B-T, or with no signature) must still open, their components raw.
- **Our cases** from `tests/pki`, crossing serialization, payload form, `sigD`, `b64` and every operation, and adding what DSS's corpus lacks: escapes, non-ASCII, numbers in every position, `HttpHeaders` if it stays in.

Rejected: a lenient parser that takes the last duplicate (DSS refuses them, and an attacker could split what the signer and a verifier see); serializing `etsiU` or headers again before hashing; refusing unknown members; creating `sigT`, clear `etsiU`, compact co-signatures or `x5c` outside the protected header; recreating DSS's cases one by one.

## Left for the maintainer

- `HttpHeaders` `sigD`: in or out? No DSS file uses it; 4 DSS cases create it.
- `x5u` and `kid`: DSS writes `kid` by default and has `x5u` cases. Does rades write `kid`, and does it take `x5u`?
- QWAC 2 TLS certificate binding (6 cases, a JAdES profile of TS 119 411-5): out of M6, or its own ticket?
