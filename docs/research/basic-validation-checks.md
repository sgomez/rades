# What basic validation checks without trust anchors or revocation

Resolves [#453](https://github.com/sgomez/rades/issues/453), for the map [#451](https://github.com/sgomez/rades/issues/451). Researched 2026-12-19.

**V** is EN 319 102-1 V1.4.1 (2024-06), the latest published. **A** is TS 119 312 V2.1.1 (2026-06), the latest published. **DSS** is DSS 6.5.1; its classes are under `dss-validation/src/main/java/eu/europa/esig/dss/validation/process/`, written below from `bbb/` (the building blocks) on, and its default policy is `dss-policy-jaxb/src/main/resources/policy/constraint.xml`. *Inference* marks what follows from the text but is not written in it.

## 1. What the standard calls basic validation

- **Basic validation (V §5.3.4) runs six blocks:** format checking (§5.2.2), identification of the signing certificate (§5.2.3), validation context initialization (§5.2.4), X.509 validation (§5.2.6), cryptographic verification (§5.2.7) and signature acceptance validation (§5.2.8). They may run in any order (§5.3.4 note 1). Cryptographic verification runs even when X.509 validation is INDETERMINATE, and the X.509 status then wins (§5.3.4 step 5 (f)).
- **It never reaches TOTAL-PASSED here.** X.509 validation needs trust anchors (V Table 12: mandatory). Without them, step 2 builds no chain and returns INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND. So the best possible result is INDETERMINATE, whatever else holds. This confirms the map's "facts, not a verdict".
- **The validation time is the current time** (V §5.1.3 note 1, §5.2.6.1, §5.3.3). The claimed signing time is only "prima facie" evidence (§5.5.2 note 1). Without a constraint it is only passed on to the driving application (§5.2.8.4.2.2).
- **Format checking covers only the base format** (CMS, JWS…), "to the extent" the cryptographic verification can process it. Profile and level conformance is not format checking; a policy can ask for it in SAV (§5.2.2.1 and its note).
- **An attribute that is present but malformed counts as absent** in SAV (§5.2.8.4.1).
- **A countersignature that fails never fails its parent** unless a constraint says so (§5.2.8.4.2.6).
- **Report contents (§5.1.3):** when no sub-indication of Table 6 fits an INDETERMINATE, the SVA returns "a custom diagnostic". The validation time and the validation data used are always part of the output.

## 2. At what time each check is judged

| Time | Where V uses it | Without a trust anchor |
| --- | --- | --- |
| **Now** (validation time) | Every block of §5.3: the signing certificate's dates (§5.2.6.4 step 7), algorithms (§5.2.8.4.1) | The only time a check can be judged at. rades takes it as an input (CLAUDE.md constraint 3) |
| **Claimed signing time** (`signing-time`, `iat`/`sigT`, PDF `/M`) | Shown to the DA (§5.2.8.4.2.2). The DA may pass it in as the "time indication for signature existence" (§5.5.2 note 2) | A claim. Checks against it say that the signature contradicts itself, nothing more |
| **Content time stamp `genTime`** | §5.3.4 step 4: proves the signature was made *after* it, so a revoked or expired certificate becomes FAILED/REVOKED or FAILED/EXPIRED. Step 6: CRYPTO_CONSTRAINTS_FAILURE without NO_POE | Only "if this process returns PASSED", and the token's validation (§5.4) is a basic validation that also needs an anchor. So no proof |
| **Signature time stamp `genTime`** | §5.5.4: best-signature-time, the earliest proven existence. It gives FAILED/NOT_YET_VALID (step 4 b), clears REVOKED_NO_POE (4 a), OUT_OF_BOUNDS_NOT_REVOKED (4 d) and old algorithms (4 c), and is used for SAV again (step 8) | A token counts only when §5.4 returns PASSED (step 3 b). Without an anchor none does, so best-signature-time stays *now* |

Two consequences:

- **Without an anchor no time stamp proves anything.** Its `genTime` is what its TSA claims, like the claimed signing time.
- **Without revocation, a time stamp would not clear an expired certificate anyway.** Step 4 b returns OUT_OF_BOUNDS_NO_POE as it is. Only OUT_OF_BOUNDS_NOT_REVOKED, which needs revocation data, is cleared (step 4 d). It does still detect NOT_YET_VALID and old algorithms.

## 3. How DSS behaves (the oracle)

- **Every block runs, whatever the earlier ones returned.** `BasicBuildingBlocks.execute` runs FC, ISC, VCI, AOV, XCV, CV and SAV one after the other, keeps each result and merges the conclusions. AOV (algorithm obsolescence) is DSS's own block: it computes the algorithm results once at the validation time, and XCV and SAV read them.
- **Without a trusted chain, XCV checks nothing about the certificate.** `xcv/X509CertificateValidation.initChain` stops at `ProspectiveCertificateChainCheck` (INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND). `SubX509CertificateValidation` (dates, key usage, critical extensions, EKU) runs only for a trusted chain, or when the policy does not enforce the prospective chain. To compare a certificate finding with DSS, the oracle must trust the generated test root. `oracles/dss/Dss.java` already does so, and `oracles/dss/policy.xml` lowers missing revocation data to WARN. Nothing else is needed.
- **DSS tries every certificate it has.** `dss-spi/.../x509/SignatureIntegrityValidator.validate` verifies first with the best candidate. That is one matching a signed reference (digest, or issuer and serial), else the one that matches the CMS `sid`. If that fails, DSS tries every other candidate and keeps the first that verifies (`CandidatesForSigningCertificate.getTheBestCandidate`, `CertificateValidity.isValid`).
- **Algorithm dates, at the validation time** (`aov/`, `Cryptographic` in the policy). SHA-1 2012-08-01, MD5 2004-08-01, SHA-224 2029-01-01. RSA and RSASSA-PSS: 1024 and 1536 bits 2019-10-01, 1900 bits 2027-01-01, 3000 bits 2035-01-01 (RSA) or none (PSS). ECDSA: 224 bits 2021-10-01, 256 bits none. EdDSA is not accepted by default; rades' oracle policy enables it.
- **Dates later than the policy's `UpdateDate` (2026-02-01) only warn.** `aov/cc/checks/SignatureAlgorithmAtValidationTimeCheck.getLevel` uses `LevelAfterUpdate="WARN"` for any algorithm whose expiration date is after the suite's update date. So from 2027-01-01, DSS *warns* on RSA-2048 but *fails* on SHA-1 (INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE).
- **Time stamps are tokens with their own building blocks.** They have their own FC, ISC, XCV (EKU `timeStamping` FAIL), CV (`MESSAGE_IMPRINT` digest matcher) and SAV (`sav/TimestampAcceptanceValidation`: signing-certificate attribute, TSA name WARN). They run only at validation level TIMESTAMPS and above (`DetailedReportBuilder.executeAllBasicBuildingBlocks`). `vpfltvd/ValidationProcessForSignaturesWithLongTermValidationData` drops a token whose imprint does not match (`TimestampMessageImprintWithIdCheck`, WARN) and checks the order of the tokens (`TimestampCoherenceOrderCheck`, `Coherence` WARN).

## 4. The checks, block by block

"Formats" is **C** CAdES, **P** the CMS of a PDF signature, **S** ASiC with CAdES, **J** JAdES. "Level" is DSS's default policy. "Judged at" is from §2; "-" means no time is involved.

### Format checking (FAILED/FORMAT_FAILURE)

| Check | Formats | DSS (level) | Judged at |
| --- | --- | --- | --- |
| The signature parses as its base format (CMS `SignedData`, JWS) | all | read before the BBBs; `FormatCheck` only filters formats | - |
| Signed attributes carry `message-digest` (and `content-type` equal to `eContentType`), RFC 5652 §11.1–§11.2 | C P S | `sav/checks/MessageDigestOrSignedPropertiesCheck` (FAIL), as SIG_CONSTRAINTS_FAILURE | - |
| A PDF signature's CMS has exactly one `SignerInfo` | P | `fc/checks/SignerInformationStoreCheck` (FAIL) | - |
| `/ByteRange` has four integers, starts at 0, its gap is exactly the `/Contents` string, and it covers all of its revision | P | `fc/checks/ByteRangeCheck`, `ByteRangeAllDocumentCheck` (FAIL), `ByteRangeCollisionCheck` (WARN); `dss-pades/.../pdf/AbstractPDFSignatureService.validateByteRange` | - |
| ECDSA curve matches the `alg` hash (RFC 7518 §3.4) | J | `fc/checks/EllipticCurveKeySizeCheck` (WARN) | - |
| `crit` lists only parameters the reader understands (RFC 7515 §4.1.11) | J | parse time | - |
| Container: a signed file is missing; `mimetype` content; files no signature covers | S | `fc/checks/SignedFilesPresentCheck` (FAIL), `AcceptableMimetypeFileContentCheck` (WARN), `AllFilesSignedCheck` (WARN) | - |

### Identification of the signing certificate (INDETERMINATE/NO_SIGNING_CERTIFICATE_FOUND)

| Check | Formats | DSS (level) | Judged at |
| --- | --- | --- | --- |
| A certificate matches the signer's identifier: CMS `sid` (issuer and serial, or SKI); JWS `x5c[0]`, else the signed digest references | all | `isc/checks/SigningCertificateRecognitionCheck` (FAIL) | - |
| The digest in `signing-certificate(-v2)` / `x5t#S256` / `x5t#o` / `sigX5ts` matches that certificate (V §5.2.3.4 steps 1–2) | all | `DigestValuePresentCheck`, `DigestValueMatchCheck` (FAIL) | - |
| `IssuerSerial` in the reference, or JAdES `kid`, matches: a **warning** only (step 3) | all | `IssuerSerialMatchCheck` (WARN), `sav/checks/KeyIdentifierMatchCheck` (WARN) | - |

### X.509 validation, restricted to the certificate itself

| Check | Sub-indication | DSS (level) | Judged at |
| --- | --- | --- | --- |
| No chain to a trust anchor | INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND | `xcv/checks/ProspectiveCertificateChainCheck` (FAIL) | now |
| Now is outside the signing certificate's `notBefore`–`notAfter` (§5.2.6.4 step 7) | INDETERMINATE/OUT_OF_BOUNDS_NO_POE (revocation is never known here) | `xcv/sub/checks/CertificateValidityRangeCheck` (FAIL), trusted chain only | now |
| The content time stamp is after `notAfter` (§5.3.4 step 4) | would be FAILED/EXPIRED, if the token passed | `vpfbs/checks/TimestampGenerationTimeNotAfterCertificateExpirationCheck` | content TST `genTime` |
| A signature time stamp is before `notBefore` (§5.5.4 step 4 b) | would be FAILED/NOT_YET_VALID, if the token passed | `vpfltvd/checks/BestSignatureTimeNotBeforeCertificateIssuanceCheck` | signature TST `genTime` |

### Cryptographic verification

| Check | Formats | Sub-indication | DSS (level) |
| --- | --- | --- | --- |
| The signed content is available: detached content, `sigD` objects, ASiC data objects or `ASiCManifest` entries | C J S | INDETERMINATE/SIGNED_DATA_NOT_FOUND | `cv/checks/ReferenceDataExistenceCheck`, `ManifestEntryExistenceCheck` (FAIL / WARN) |
| `message-digest` equals the content's hash (the `/ByteRange` bytes for P); each `sigD` digest; each `ASiCManifest` `DataObjectReference` | all | FAILED/HASH_FAILURE, naming the object | `cv/checks/ReferenceDataIntactCheck` (FAIL), `ManifestEntry…` |
| The signature value verifies with the signing certificate's key | all | FAILED/SIG_CRYPTO_FAILURE | `cv/checks/SignatureIntactCheck` (FAIL) |

None of these depends on time.

### Signature acceptance validation (INDETERMINATE/SIG_CONSTRAINTS_FAILURE)

| Check | Formats | DSS (level) | Judged at |
| --- | --- | --- | --- |
| A signed signing-certificate reference is present, and only one | all | `SigningCertificateAttributePresentCheck`, `UnicitySigningCertificateAttributeCheck` (WARN) | - |
| A claimed signing time is present | all | `SigningTimeCheck` (**FAIL**) | - |
| The claimed signing time is within the signing certificate's validity | all | `SigningTimeInCertificateValidityRangeCheck` (FAIL) | claimed signing time |
| The content time stamp's imprint matches the content (§5.2.8.4.2.5 step 2) | C J S | `contentTimestampMessageImprint`, not run by default | - |
| Each countersignature, validated as a signature over the parent's value; never fails the parent (§5.2.8.4.2.6) | C J | separate token (`Context.COUNTER_SIGNATURE`) | as its own signature |

### Algorithms (INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE)

| Material | A | DSS | Judged at |
| --- | --- | --- | --- |
| Signature algorithm and key size of the signature value | §6, §8.4 Tables 6–7, Annex D Table D.2 | `aov/SignatureAlgorithmObsolescenceValidation` | now (a passed signature TST would move it to its `genTime`, §5.5.4 4 c) |
| Digest of `message-digest`, of `sigD`, of `ASiCManifest` references | §5 Table 1, Annex D Table D.1 | digest matchers in AOV | now |
| Digest of the signing-certificate reference | as above | `aov/checks/SigningCertificateRefDigestAlgorithmCheck` | now |
| The signing certificate's own signature algorithm | as above | the certificate chain in AOV | now (V §5.5.4 step 10 keeps certificates at now) |

What A says, and where it does not agree with itself:

- **SHA-224 is L[2028]** in Table 1, but Annex D Table D.1 lists it as discontinued since this version, suggesting "< 2026-01-01". DSS uses 2029-01-01.
- **RSA from 1900 to 3000 bits is L[2026]**, to 2026-12-31, in Table 6. Table D.2 suggests "< 2026-01-01". DSS uses 2027-01-01, and only warns past it (§3).
- **SHA-1 is discontinued:** "< 2012-08-01" (Table D.1). DSS uses the same date and fails past it.
- **EdDSA is R** (Table 2, §8.4 note 2). DSS's default policy omits it.
- **ECDSA curves:** only FRP256v1, brainpool P256r1/P384r1/P512r1 and P-256/P-384/P-521 (Table 3).
- **A time-stamp imprint hash "should never be a legacy mechanism"** at the time the token is made (§9.2).

### The time stamp's own checks (B-13)

Each signature time stamp, content time stamp and PDF document time stamp is a basic signature (V §5.4.1). It gets the blocks above plus these checks:

| Check | Sub-indication | DSS (level) | Judged at |
| --- | --- | --- | --- |
| The token is `SignedData` over `TSTInfo` with one `SignerInfo` (RFC 3161 §2.4.2) | FORMAT_FAILURE | parse time | - |
| The TSA certificate is in the token or supplied, and its ESS `signing-certificate(-v2)` matches (RFC 3161 §2.4.1, RFC 5816) | NO_SIGNING_CERTIFICATE_FOUND | `isc/` for `Context.TIMESTAMP` (FAIL) | - |
| The imprint matches: the hash of the `SignerInfo` signature value (CAdES `signature-time-stamp`); the ASCII of the JWS `signature` string (JAdES `sigTst`, TS 119 182-1 §5.3.4); the content (content time stamp); the `/ByteRange` bytes (document time stamp) | HASH_FAILURE; a signature time stamp that fails is dropped from the set (V §5.5.4 step 3 a) | `cv/checks/ReferenceDataIntactCheck` on `MESSAGE_IMPRINT` (FAIL); `vpfltvd/checks/TimestampMessageImprintWithIdCheck` (WARN) | - |
| The token's signature verifies with the TSA key | SIG_CRYPTO_FAILURE | `SignatureIntactCheck` (FAIL) | - |
| The TSA certificate has one EKU, critical, `id-kp-timeStamping` (RFC 3161 §2.3) | CHAIN_CONSTRAINTS_FAILURE | `xcv/sub/checks/ExtendedKeyUsageCheck` (FAIL), trusted chain only | - |
| Now is within the TSA certificate's validity | OUT_OF_BOUNDS_NO_POE | `CertificateValidityRangeCheck`, trusted chain only | now |
| `TSTInfo.tsa`, if present, names the TSA certificate | custom diagnostic | `sav/checks/TSAGeneralNameValueMatchCheck`, `…OrderMatchCheck` (WARN) | - |
| Content time stamps come before signature time stamps, allowing for `accuracy` and `ordering` (V §5.5.4 step 4 e, RFC 3161 §2.4.2) | TIMESTAMP_ORDER_FAILURE | `vpfltvd/checks/TimestampCoherenceOrderCheck` (WARN) | the `genTime`s |
| Imprint hash and token signature algorithm | CRYPTO_CONSTRAINTS_FAILURE_NO_POE | `aov/TimestampAlgorithmObsolescenceValidation` | imprint hash at `genTime` (A §9.2); signature at now |

## 5. Recommendation: the catalogue of findings for rades

Each signature, countersignature and time-stamp token gets a list of typed findings. Each finding is named after V's sub-indication where one fits, carries the material it concerns (signature value, a `sigD` or manifest object, the signing certificate, a time stamp), and says at which time it was judged. rades claims no indication.

1. **The validation time is an input**, like every other time in rades. It is reported with the findings (V §5.1.3).
2. **`FormatFailure`** only for what stops cryptographic verification (V §5.2.2): a missing `message-digest` or `content-type`, a PDF CMS without exactly one `SignerInfo`, a `/ByteRange` that is malformed or does not match `/Contents` and its revision, a token that is not `SignedData` over `TSTInfo`. Reading failures stay errors of reading. Profile faults stay [defects](../../GLOSSARY.md) of the read signature: they are not findings and are not FORMAT_FAILURE.
3. **`NoSigningCertificateFound`**: no certificate matches the `sid`, `x5c[0]` or a signed digest reference, or the signed digest does not match. The signer may supply the certificate (V Table 9). A mismatched `IssuerSerial` or `kid` is a separate finding (V §5.2.3.4 step 3: a warning).
4. **`NoCertificateChainFound`**, always, so that no consumer can read the absence of other findings as "valid".
5. **`OutOfBoundsNoPoe`**: now is outside the signing certificate's validity. The same check applies to each TSA certificate.
6. **`SignedDataNotFound`, `HashFailure`, `SigCryptoFailure`** as in §4, each naming the object. The cryptographic checks run even after an identification or format finding, as long as there is a key and bytes to check.
7. **Claimed signing time:** `NoClaimedSigningTime`, and `ClaimedSigningTimeOutsideCertificate` judged at the claimed time. Both are SIG_CONSTRAINTS_FAILURE in DSS, which fails on them by default.
8. **Signing-certificate reference:** `NoSigningCertificateReference` and `SeveralSigningCertificateReferences` (DSS WARN).
9. **`WeakAlgorithm`**, per piece of material: the algorithm, the key size and the date up to which A held it reliable, judged at now. It is CRYPTO_CONSTRAINTS_FAILURE_NO_POE. It covers the signature value, each digest, the signing-certificate reference digest and the signing certificate's own signature. The dates are a table in the crate, cited to A Annex D and Tables 1 and 6. This is the map's A-03 SHA-1 finding.
10. **`UnsupportedAlgorithm`** (MD5, MD2, anything rades does not compute): the check is not done and the finding says so. This is V's "custom diagnostic" (§5.1.3). DSS verifies MD5 and flags it as weak, so the oracle differs here on purpose.
11. **Time stamps (B-13):** every check of the last table in §4. The imprint check is `HashFailure` on the token. The token's `genTime` is reported as *claimed by an unverified TSA*, never as proof of existence. Two findings say what a trusted time stamp would prove: `ExpiredBeforeContentTimeStamp` (the content time stamp is after `notAfter`, V §5.3.4 step 4) and `NotYetValidAtSignatureTimeStamp` (a signature time stamp is before `notBefore`, §5.5.4 step 4 b). Both are judged at that `genTime`. `TimestampOrderFailure` covers the order of the tokens.
12. **Countersignatures** get their own findings and never change their parent's (V §5.2.8.4.2.6).

## 6. Left out, and why

| Left out | Reason |
| --- | --- |
| Chain building and path validation: CERTIFICATE_CHAIN_GENERAL_FAILURE, unsupported critical extensions, CA basic constraints, name constraints | B-17, B-18: out of the map |
| Revocation: REVOKED, REVOKED_NO_POE, REVOKED_CA_NO_POE, TRY_LATER, the freshness checker, REVOCATION_OUT_OF_BOUNDS_NO_POE, OUT_OF_BOUNDS_NOT_REVOKED | M14, M16 |
| Trust anchors, sunset dates, trusted-list status, NO_CERTIFICATE_CHAIN_FOUND_NO_POE | M17 |
| Validation context initialization: POLICY_PROCESSING_ERROR, SIGNATURE_POLICY_NOT_AVAILABLE | No policy is checked in basic validation (#451 out of scope) |
| Proven EXPIRED, NOT_YET_VALID, REVOKED and best-signature-time | A time stamp proves nothing until its TSA chains to an anchor (§2). Reported as findings judged at `genTime` instead (§5, item 11) |
| Key usage, EKU of the signer, QC statements, subject fields: CHAIN_CONSTRAINTS_FAILURE | X.509 validation constraints of a policy (M16), and certificate filters are the consumer's (#451). The values stay readable on `Certificate` |
| Time-stamp delay, claimed signing time against `genTime` | Needs a delay constraint (V §5.5.4 step 5). Both times are reported |
| Certified roles and signed assertions (§5.2.8.4.2.7), all certificates of the path referenced (`AllCertificatesInPathReferencedCheck`) | Need attribute-certificate validation, or a chain |
| PDF signature-dictionary consistency, DocMDP, FieldMDP, changes after signing, PDF/A | Release (2) |
| XAdES, ASiC with XAdES, `ReferencesNotAmbiguousCheck`, `SignatureNotAmbiguousCheck` | Release (3) |
| CAdES `archive-time-stamp-v3` hash index, archive time stamps | M15 |
| `x5u` and AIA retrieval | No network in basic validation. A certificate only behind `x5u` gives NoSigningCertificateFound unless it is supplied |

## 7. Rejected alternatives

- **Reporting V's indications** (TOTAL-PASSED, INDETERMINATE…). Without an anchor the only honest indication is INDETERMINATE for every signature, which says nothing. A PASSED would contradict Table 5, which requires the signing certificate to have been found trustworthy.
- **Trusting the chain the signature embeds,** or a self-signed certificate in it. Trust anchors are an input (V Table 12, §5.2.6.4 step 1). Trusting what the signer sent defeats the purpose.
- **Judging at the claimed signing time or at an unverified `genTime`.** V treats the first as prima facie only (§5.5.2 note 1). It accepts the second only from a token that passed (§5.5.4 step 3 b). Both are reported as claims instead.
- **Copying DSS's FAIL and WARN levels.** They are a validation policy, which is a verdict. rades reports the facts and the consumer ranks them. The levels only serve to map findings to DSS's checks in the oracle.
- **Trying every embedded certificate until one verifies,** as `SignatureIntegrityValidator` does. V §5.2.3 identifies the certificate by the signature's references, and a search would hide a wrong `sid` or `kid`. rades verifies with the identified certificate and reports when none matches.
- **Failing on every legacy algorithm,** or ignoring algorithm dates. A's dates are the standard's. A finding with the date lets the consumer weigh it, which neither extreme does.

## 8. Open points

- **RSA-2048 from 2027-01-01.** Read strictly, A makes every RSA key under 3000 bits a `WeakAlgorithm` at now from that date (Table 6), or already since 2026-01-01 (Table D.2), and most certificates in use are RSA-2048. DSS only warns. The facts do not settle whether the catalogue should tell a broken algorithm (SHA-1, past a practical attack or Annex D) from a legacy one past its end date. This needs a grilling ticket.
- **A missing `message-digest`** is FORMAT_FAILURE by V §5.2.2 (cryptographic verification cannot run), and SIG_CONSTRAINTS_FAILURE in DSS (`MessageDigestOrSignedPropertiesCheck`). The recommendation follows V, so the oracle's mapping has to account for the difference.
- **SHA-1 needs a dependency.** rades does not compute SHA-1 (`sha1` is a dev-dependency only, see `src/time_stamp.rs`). Verifying SHA-1 signatures and `signing-certificate` v1 references (A-03) adds RustCrypto's `sha1`.
- **What A's next version and the EN-to-be of TS 119 182-1 change** was not checked. Neither is published.

## Sources

- ETSI EN 319 102-1 V1.4.1 (2024-06), `etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/`: §5.1.3 Tables 5–6, §5.2.2–§5.2.8, §5.3, §5.4, §5.5.
- ETSI TS 119 312 V2.1.1 (2026-06), `etsi.org/deliver/etsi_ts/119300_119399/119312/02.01.01_60/`: §5 Table 1, §6.2 Tables 2–3, §8.4 Tables 6–7, §9.2–§9.5, Annex D Tables D.1–D.3.
- IETF RFC 3161 §2.3, §2.4.1–§2.4.2; RFC 5652 §11.1–§11.2; RFC 5816; RFC 7515 §4.1.6, §4.1.8, §4.1.11; RFC 7518 §3.4.
- ETSI TS 119 182-1 V1.2.1 §5.3.4, as summarized in the `research/jades-standards` branch.
- DSS 6.5.1 (local checkout, tag `6.5.1`): the classes named above, `dss-spi/.../x509/SignatureIntegrityValidator.java`, `CandidatesForSigningCertificate.java`, `CertificateValidity.java`, `dss-pades/.../pdf/AbstractPDFSignatureService.java`, and the default policy `dss-policy-jaxb/src/main/resources/policy/constraint.xml`. Behaviour is summarized; no code is reproduced.
