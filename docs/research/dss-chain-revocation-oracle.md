# DSS as the oracle for chains and revocation

How DSS 6.5.1 can judge chains, revocation and the resulting indication offline and reproducibly, and the cases to generate (#583, map #580). Measured on 2026-12-30 with JBang on generated keys and certificates only. DSS's behaviour is described in our own words, from its source at tag 6.5.1 (class names in parentheses).

## Answer

DSS can do it, with four changes to `Dss.java` and four to `policy.xml`:

- **Fixed time:** `setValidationTime`.
- **Generated CRLs and OCSP responses**, given as material of the document, not as an online source.
- **Validation level pinned** to `LONG_TERM_DATA`, and the basic indication read beside it.
- **Revocation data for each case**, named by the manifest.
- **Policy:** DSS's default `FAIL` for missing revocation data, freshness by `nextUpdate`, and `FAIL` for three chain checks and for expired algorithms.

The relaxed rule for missing revocation can go. With one CRL for each CA of `tests/pki`, the 1,061 signatures of the manifests keep their verdicts except in 7 files, which have a cheap fix.

## The proof

A CAdES signature by a generated signer, under a generated intermediate and root, validated offline at 2026-12-31T00:00:00Z with DSS's default levels for revocation:

| Revocation data | B-B | B-T, stamped 2026-06-01 |
| --- | --- | --- |
| None | `INDETERMINATE:CERTIFICATE_CHAIN_GENERAL_FAILURE` | the same |
| Good CRL of each CA | `TOTAL_PASSED` | `TOTAL_PASSED` |
| Good OCSP response and the root's CRL | `TOTAL_PASSED` | `TOTAL_PASSED` |
| Revoked on 2026-07-01 | `INDETERMINATE:REVOKED_NO_POE` | basic `INDETERMINATE:REVOKED_NO_POE`, long-term `PASSED` |
| Revoked on 2026-05-01 | `INDETERMINATE:REVOKED_NO_POE` | `INDETERMINATE:REVOKED_NO_POE` in both |

The 74 cases tried gave the same output in two runs, with new keys each time. A run takes under 10 s, JBang included.

## Validation time

- `SignedDocumentValidator.setValidationTime` reaches the validation context, the diagnostic data and the process. The same files give other verdicts at other times: revoked on 2026-07-01, the signature passes at 2026-06-15.
- **One leak:** when DSS chooses between an online OCSP response and an online CRL, it checks the issuer of each at the system's time (`RevocationDataLoadingStrategy`). Giving the data as document material avoids that code. Read in the source, not reproduced.
- `Dss.java` sets no time today, so its verdicts follow the clock. `manifest_agreement.rs` already uses 2026-12-31T00:00:00Z. Both should use one constant.

## How DSS picks revocation data

| Step | Rule |
| --- | --- |
| Offline source | Of several CRLs or responses, keeps the one with the latest `thisUpdate` (`OfflineRevocationSource`) |
| Online loader | OCSP first; the CRL only if the response is not acceptable. One item per certificate reaches the process |
| Document material | **Every** item reaches the process |
| Validation process | Of the acceptable ones, the latest `producedAt`, or `thisUpdate` for a CRL (`CertificateRevocationSelector`) |
| Acceptable | Known status, known issuer with a chain, valid signature, `thisUpdate` present and not before the certificate was issued, and the issuer still informs about it: `thisUpdate` not after its `notAfter`, unless `expiredCertsOnCRL`, `archiveCutOff` or `certHash` says so. For OCSP, also the responder valid at `producedAt` and a matching responder id |

The way in changes verdicts. With a good OCSP response and a newer CRL that revokes, the online source gives `TOTAL_PASSED` and document material `REVOKED_NO_POE`. The second is the standard's "latest acceptable", so use it: a `ValidationContextExecutor` that adds an `ExternalResourcesCRLSource` and an `ExternalResourcesOCSPSource` to the context before validating it. DSS still marks the data as external, and no level changed in today's manifests.

## Freshness

**The default policy does not judge freshness**: `RevocationFreshness` is `IGNORE`, so an expired CRL or OCSP response passes. Replacing its 8 lines with `RevocationFreshnessNextUpdate Level="FAIL"` makes DSS require `thisUpdate` to be later than the time minus (`nextUpdate` − `thisUpdate`), in practice time < `nextUpdate`. Then:

- expired data, or data with no `nextUpdate`, is `TRY_LATER`;
- with a signature time stamp, the long-term process judges it again at the time of the stamp: a CRL issued after the stamp passes though it has expired since;
- data with a `thisUpdate` in the future passes.

`RevocationFreshness` with a value sets a maximum age instead. The two are exclusive in DSS, so a maximum age set by the caller needs a second policy file for its cases.

## Which indication to compare

| Process | Clause | Signature time | Where |
| --- | --- | --- | --- |
| Basic | §5.3 | Validation time | Detailed report |
| Long-term data | §5.5 | Earliest valid signature time stamp | Detailed report |
| Archival data | §5.6 | Adds archive time stamps and past validation | Detailed report |

The simple report, which `Dss.java` reads, gives the highest process that ran: archival by default. `setValidationLevel(LONG_TERM_DATA)` makes it §5.5, and the token verdicts stay. No signature of today's manifests has different indications in the three.

- B-T cases that differ between basic and long-term: signer or CA revoked or suspended after the stamp, signer expired since, CRL expired since.
- A B-B can differ too: with the signer **revoked and the root's CRL expired**, basic gives `REVOKED_NO_POE` and long-term `TRY_LATER`.
- Long-term and archival never differed in these cases. They will with B-LTA, so (3) raises the level for its own cases and leaves these.

A token that does not pass does not fail the signature. The signature is judged at the validation time, so the `#dss-time-stamp` lines are the ones that check the TSA's chain and revocation.

## The policy and today's manifests

All directories of `just oracles`, 1,061 signatures, at 2026-12-31:

| Policy and data | Mismatch lines |
| --- | --- |
| Today's policy | 0 |
| Missing revocation back to `FAIL`, no data | 922 |
| The same, with a CRL for each of `root`, `intermediate` and `intermediate-ed25519` | 11 |
| The same, with `expiredCertsOnCRL` in the intermediate's CRL | 7 |
| The same, with freshness, chain checks and algorithm dates at `FAIL`, and level `LONG_TERM_DATA` | 7 |

The 7 left:

- **3 with an expired signer or TSA** now get `OUT_OF_BOUNDS_NOT_REVOKED` instead of `OUT_OF_BOUNDS_NO_POE`. The new verdict is right: revocation is now known. Change the lines.
- **4 with a signer not valid until 2090** get `CERTIFICATE_CHAIN_GENERAL_FAILURE`, because the CRL is older than the certificate. A CRL dated 2090, given only to those four, brings back `TOTAL_FAILED:NOT_YET_VALID` in all of them.

**Algorithm dates.** The policy only warns about algorithms that expired after 2026-02-01 (`LevelAfterUpdate="WARN"`), so DSS still passes RSA-2048 after 2027-01-01, when rades calls it weak. With `FAIL`, the RSA-2048 line of `tests/cades` changes at 2027-01-02 to `CRYPTO_CONSTRAINTS_FAILURE_NO_POE`, and nothing else does.

**Chain checks.** Name constraints, policy tree and unknown critical extensions only warn by default. A chain that breaks the first or the last passes; at `FAIL` it is `CERTIFICATE_CHAIN_GENERAL_FAILURE`, and no line of today's manifests changes.

## Who may sign an OCSP response

rades accepts a response only from one of these (RFC 6960 §4.2.2.2):

- **The CA that issued the certificate**, with the key that signed it.
- **A delegated responder**, whose certificate that same CA issued directly and which has the `id-kp-OCSPSigning` extended key usage. It must be valid and not revoked; `ocsp-nocheck` waives the check of its revocation (§4.2.2.2.1).

Any other response is ignored, as if it had not been given. A responder without the purpose, one issued by another CA and a revoked one each need a test of rades' own.

## Where the verdict is not enough

`CERTIFICATE_CHAIN_GENERAL_FAILURE` stands for almost any chain or revocation fault: no data, bad signature, unknown status, broken constraint. Agreement with DSS does not prove that rades found the right one. Each case also needs a test of the finding.

## What to generate

A CA of its own under the test root, so the CRLs of `tests/pki` stay clean, and few signatures with many sets of revocation data: a case is a signature, its data, a time and the verdicts. Everything is dated from 2026-01-01, with validation at 2026-12-31.

- **Certificates:** revocation CA, signer, signer expired since 2026-10-01, a TSA and one expired since, and four responders: with `ocsp-nocheck`, without it, without the purpose, and expired. The test root is only valid from 2026-10-21, so this needs a root of its own or later dates.
- **Signatures:** B-B and B-T of each signer. CAdES for every case, and one good and one revoked B-T for each of the other formats: chain and revocation do not depend on the format.

**CRLs in `generate.sh`:** `openssl ca -gencrl` takes both dates (`-crl_lastupdate`, `-crl_nextupdate`), and with `-sigopt nonce-type:1` two runs with a P-384 CA were identical byte by byte (OpenSSL 3.5.5). Ask for extensions with `-crlexts`: without them the CRL is version 1. `expiredCertsOnCRL` goes in as a raw OID.

**OCSP outside OpenSSL:** `openssl ocsp` always writes the current time in `producedAt` and `thisUpdate`. Use a small BouncyCastle program under `oracles/dss`, run by hand as `GenerateXades.java` is, with the dates as constants. Commit its output, as `tests/pki` does: no run regenerates it.

## Cases

Verdicts measured with the recommended policy. "Basic" appears only where it differs. `CCGF` is `CERTIFICATE_CHAIN_GENERAL_FAILURE`; all but `TOTAL_PASSED` are `INDETERMINATE`. Unless it says otherwise, the root's CRL is good.

**CRL, B-B**

| Case | DSS |
| --- | --- |
| Good | `TOTAL_PASSED` |
| None; only for the CA; only for the signer | `CCGF` |
| Signer revoked | `REVOKED_NO_POE` |
| Revocation date after the validation time | `TOTAL_PASSED` |
| On hold | `TRY_LATER` |
| CA revoked | `REVOKED_CA_NO_POE` |
| Signer and CA revoked | `REVOKED_NO_POE` |
| Expired CRL; no `nextUpdate` | `TRY_LATER` |
| Expired CRL that revokes | `REVOKED_NO_POE` |
| Signer revoked, root's CRL expired | `TRY_LATER`; basic `REVOKED_NO_POE` |
| `thisUpdate` in the future | `TOTAL_PASSED` |
| Bad signature; CRL of another CA; CA without `cRLSign` | `CCGF` |
| Old good and new revoked | `REVOKED_NO_POE` |
| Old revoked and new good | `TOTAL_PASSED` |

**OCSP, B-B**

| Case | DSS |
| --- | --- |
| Good, signed by the CA; by a responder with `ocsp-nocheck` | `TOTAL_PASSED` |
| Revoked, signed by the CA; by a responder | `REVOKED_NO_POE` |
| On hold | `TRY_LATER` |
| Unknown; bad signature; for another certificate | `CCGF` |
| Expired; no `nextUpdate` | `TRY_LATER` |
| Responder without `ocsp-nocheck`, no data for it | `CCGF` |
| The same, with a CRL that covers it | `TOTAL_PASSED` |
| Responder expired before `producedAt` | `CCGF` |
| Responder expired after `producedAt` | `REVOCATION_OUT_OF_BOUNDS_NO_POE` |
| Good, and a newer CRL that revokes | `REVOKED_NO_POE` |
| Revoked, and an older good CRL | `REVOKED_NO_POE` |

**Time stamp, B-T**

| Case | DSS |
| --- | --- |
| Good | `TOTAL_PASSED` |
| Signer revoked after the stamp | `TOTAL_PASSED`; basic `REVOKED_NO_POE` |
| Signer revoked before the stamp | `REVOKED_NO_POE` |
| CA revoked after the stamp | `TOTAL_PASSED`; basic `REVOKED_CA_NO_POE` |
| CA revoked before the stamp | `REVOKED_CA_NO_POE` |
| On hold after the stamp | `TOTAL_PASSED`; basic `TRY_LATER` |
| On hold before the stamp | `TRY_LATER` |
| CRL expired, issued after the stamp | `TOTAL_PASSED`; basic `TRY_LATER` |
| CRL expired before the stamp | `TRY_LATER` |
| TSA revoked, before or after the stamp | `TOTAL_PASSED`; token `REVOKED_NO_POE` |
| TSA under an unknown root | `TOTAL_PASSED`; token `NO_CERTIFICATE_CHAIN_FOUND` |
| TSA expired since, revocation known | `TOTAL_PASSED`; token `OUT_OF_BOUNDS_NOT_REVOKED` |

**Expired signer**

| Case | DSS |
| --- | --- |
| B-B, CRL issued after it expired | `CCGF` |
| B-B, CRL from before it expired; `expiredCertsOnCRL` | `OUT_OF_BOUNDS_NOT_REVOKED` |
| B-B, `expiredCertsOnCRL`, revoked | `REVOKED_NO_POE` |
| B-T stamped while valid, `expiredCertsOnCRL` | `TOTAL_PASSED`; basic `OUT_OF_BOUNDS_NOT_REVOKED` |
| The same, CRL issued after it expired, without the extension | `CCGF` |
| The same, revoked before the stamp | `REVOKED_NO_POE` |

**Broken chain, B-B**

| Case | DSS |
| --- | --- |
| Unknown root; intermediate not given; bad signature on the signer's or the CA's certificate | `NO_CERTIFICATE_CHAIN_FOUND` |
| Intermediate that is no CA; without `keyCertSign`; path length exceeded | `CCGF` |
| Name constraints; unknown critical extension in the CA or in the signer | `CCGF`, only with the check at `FAIL` |
| CA expired, CRL issued after it expired | `CCGF` |
| CA expired, CRL from before, B-B and B-T | `REVOCATION_OUT_OF_BOUNDS_NO_POE` |

**What DSS's own tests cover.** `dss-validation` has 72 test classes for its validation processes and 232 for single checks. They cover every group above, and four themes left out here: revocation skipped by a certificate extension or policy, a CA that answers OCSP about itself, `archiveCutOff` and `certHash`, and the chain and hybrid validity models. The first three are candidates once (1) decides on those extensions; the research of #581 keeps to the shell model.

## Recommendation

1. **One oracle, `Dss.java`**, with the time fixed, the data given as document material and the level at `LONG_TERM_DATA`. It fails if the basic indication differs from the long-term one and no line says so.
2. **One policy, stricter:** missing revocation at `FAIL`, freshness by `nextUpdate`, name constraints, policy tree and critical extensions at `FAIL`, algorithm dates at `FAIL`.
3. **`tests/revocation`**, with the files above and a `cases.tsv`: case, signature, revocation files, time, long-term verdict, basic verdict, token verdicts. A manifest names a file once, and here a file has many cases.
4. **Standing CRLs in `tests/pki`** for its three CAs, used by every manifest, and a line that gives a file other data, for the four signers of 2090.
5. **Order:** the fixed time, the level and `tests/revocation` first, with the strict policy for that directory only. Today's manifests change policy when rades judges revocation, because `manifest_agreement.rs` must then give rades the same CRLs.

Rejected:

- **Keeping the relaxed policy.** It hides missing, invalid and unknown revocation data, and the expired signers keep a verdict that is no longer right.
- **`setCrlSource` and `setOcspSource`.** They hide all but one item per certificate, and use the system's clock.
- **`dss-pki-factory` in the oracle.** It answers by itself from a repository of certificates, so rades and DSS would not judge the same bytes. Its dates default to now, and it adds a dependency.
- **Generating the data on every run.** The CRLs and responses have to be the same for `cargo test`, which has no Java.
- **DSS's test files or its test PKI.** LGPL, and out by the map.
- **Comparing the archival indication now.** It is not what (1) implements, and a difference would appear as soon as a B-LTA is read.
- **One signature for each case.** Many more files, and nothing more tested.

## Not verified

- The effect of the system's clock on the online loader: read, not reproduced.
- Chain and revocation cases in PAdES, XAdES, JAdES and ASiC: only today's manifests were run in those formats.
- B-LT and B-LTA signatures, so nothing here says how the archival indication behaves with embedded material.
- The policy tree check, and delta, indirect and partitioned CRLs, OCSP responder identified by key, and a maximum age in the policy.

## Sources

- DSS 6.5.1 source, <https://github.com/esig/dss/tree/6.5.1>: `dss-spi` (`SignatureValidationContext`, `RevocationDataVerifier`, `RevocationDataLoadingStrategy`, `OfflineRevocationSource`, `CertificateVerifierBuilder`), `dss-validation` (`CertificateRevocationSelector`, `RevocationAcceptanceChecker`, `RevocationFreshnessChecker`, `ValidationProcessForSignaturesWithLongTermValidationData`, `SignedDocumentValidator`), `dss-policy-jaxb` (`constraint.xml`), `dss-pki-factory`.
- ETSI EN 319 102-1 §5.2.5, §5.2.6, §5.3, §5.5, §5.6, as read in [the research of #581](https://github.com/sgomez/rades/blob/research/en-319-102-1-requirements/docs/research/en-319-102-1-basic-and-time.md).
- RFC 6960 §4.2.2.2; RFC 5280 §5 and §6.
- This repo at `535b3fb`: `oracles/`, `tests/pki`, `tests/integration/manifest_agreement.rs`.
