# EN 319 102-1 §5.2 to §5.5 against today's findings

Answers [#581](https://github.com/sgomez/rades/issues/581). Read on 2026-12-30 in EN 319 102-1 **V1.4.1 (2024-06)** [EN102-1], whose clause numbers are used bare. "Inference" marks what the text does not say. DSS is 6.5.1, read for its behaviour only.

## Short answer

- `validate` covers most of the checks on the signature itself: format (§5.2.2), signing certificate (§5.2.3), cryptographic verification (§5.2.7) and the algorithm part of acceptance (§5.2.8).
- Missing: validation context (§5.2.4), freshness (§5.2.5), nearly all of §5.2.6 (chain, revocation, constraints), a validated time stamp (§5.4), best-signature-time and the rules of §5.5, and the outputs of §5.1.3.
- §5.5 can turn five sub-indications of §5.3 around: `REVOKED_NO_POE`, `REVOKED_CA_NO_POE`, `OUT_OF_BOUNDS_NOT_REVOKED`, `CRYPTO_CONSTRAINTS_FAILURE_NO_POE` (signature value and signed attributes only), and `TRY_LATER` for its two causes. It **never** turns `OUT_OF_BOUNDS_NO_POE` into `PASSED`.
- A verdict can be derived from findings, as ADR-0008 foresaw, if the new ones carry data (which certificate, which time) and not only a name.

## What has to come out (§5.1.3, §5.1.4)

| Required ("shall") | Clause | Today |
| --- | --- | --- |
| Main indication: `TOTAL-PASSED`, `TOTAL-FAILED`, `INDETERMINATE` | §5.1.3, Table 5 | None (ADR-0008) |
| Sub-indication for `TOTAL-FAILED`; for `INDETERMINATE`, **any** of those that apply, or a custom diagnostic | §5.1.3 | `FindingKind::sub_indication`, per finding |
| The policy or set of constraints used | §5.1.3 | None |
| The time the status was determined for, and the validation data used | §5.1.3 | `JudgedAt`, per finding; no data |
| Which process ran (§5.3, §5.5 or §5.6.3) | §5.1.3 | None |
| The validated chain, for `TOTAL-PASSED` | Table 5 | None |
| The checks that the constraints disabled | §5.1.4.1 | None |

Table 6 has 26 sub-indications and `SubIndication` 11. The 15 missing: `REVOKED`, `EXPIRED`, `NOT_YET_VALID`, `CERTIFICATE_CHAIN_GENERAL_FAILURE`, `CRYPTO_CONSTRAINTS_FAILURE`, `NO_CERTIFICATE_CHAIN_FOUND_NO_POE`, `REVOKED_NO_POE`, `REVOKED_CA_NO_POE`, `OUT_OF_BOUNDS_NOT_REVOKED`, `REVOCATION_OUT_OF_BOUNDS_NO_POE`, `TRY_LATER`, `CUSTOM`; the two of the signature policy (`POLICY_PROCESSING_ERROR`, `SIGNATURE_POLICY_NOT_AVAILABLE`); and `NO_POE`, which only the blocks of §5.6 return.

Three rules bind any design:

- With the same inputs plus more certificates or revocation data, `TOTAL-PASSED` and `TOTAL-FAILED` do not change; with more proofs of existence they may (§5.1.3).
- Constraints may skip a check, revocation included, but never one that would give `TOTAL-FAILED` (§5.1.4.1).
- Another algorithm is allowed if it gives the same main indication for the same inputs (§5.1.1).

## Every step against the findings

"Yes" means the fact is already found, not that a verdict comes out of it.

| Step | Result if it fails | Today |
| --- | --- | --- |
| **§5.2.2** format | `FAILED/FORMAT_FAILURE` | Yes: `FormatFailure`, `ChangeNotAllowed`. Wider than the clause, which only asks that the cryptographic check can run |
| **§5.2.3.4** certificate found, digest of its reference matches | `NO_SIGNING_CERTIFICATE_FOUND` | Yes: `NoSigningCertificateFound` |
| **§5.2.3.4** 3) issuer and serial (check: "may") | A warning, not a failure | Yes: `IssuerSerialMismatch`; `KeyIdentifierMismatch` is the JWS counterpart |
| **§5.2.3** signing certificate given by the caller | Optional input | Missing |
| **§5.2.4** constraints and trust anchors | `PASSED`, or the two policy sub-indications | Missing; the end dates of TS 119 312 are built in (`end_dates.rs`) |
| **§5.2.5** freshness | `FAILED`, which §5.2.6 turns into `TRY_LATER` | Missing |
| **§5.2.6.4** 1), 3) anchor before its sunset date, if it has one | `NO_CERTIFICATE_CHAIN_FOUND_NO_POE` | Missing |
| **§5.2.6.4** 2) build a chain, trying others on failure | `NO_CERTIFICATE_CHAIN_FOUND` | `NoCertificateChainFound`, always |
| **§5.2.6.4** 4) RFC 5280 §6.1 path validation | `CERTIFICATE_CHAIN_GENERAL_FAILURE` | Missing; not even the issuer's signature is verified |
| 4) b) signing certificate revoked | `REVOKED_NO_POE`, with time and reason | Missing |
| 4) c) signing certificate on hold | `TRY_LATER`, with the suspension time | Missing |
| 4) d) intermediate CA revoked | `REVOKED_CA_NO_POE` | Missing |
| 4) a) revocation data not fresh | `TRY_LATER`, with the data used and `nextUpdate` | Missing |
| 5) X.509 constraints | `CHAIN_CONSTRAINTS_FAILURE` | Only `NotTimeStampingCertificate` |
| 6) algorithms of the chain | `CRYPTO_CONSTRAINTS_FAILURE_NO_POE` | Only the signature on the signing certificate (`Material::SigningCertificateSignature`) |
| 7) time within the signing certificate's validity | `OUT_OF_BOUNDS_NOT_REVOKED` or `OUT_OF_BOUNDS_NO_POE` | `OutOfBoundsNoPoe`; the first needs revocation data |
| 8) time within the validity of the revocation issuer's certificate | `REVOCATION_OUT_OF_BOUNDS_NO_POE` | Missing |
| **§5.2.7.4** 1) signed data available | `INDETERMINATE/SIGNED_DATA_NOT_FOUND` | Yes: `SignedDataNotFound` |
| 2) digests | `FAILED/HASH_FAILURE` | Yes: `HashFailure` |
| 3), 4) signature value | `FAILED/SIG_CRYPTO_FAILURE` | Yes: `SigCryptoFailure` |
| **§5.2.8.4.1** algorithms reliable at the validation time | `CRYPTO_CONSTRAINTS_FAILURE_NO_POE`, listing every algorithm and its end date | Yes, at the current time: `WeakAlgorithm` |
| **§5.2.8.4.2.1** other certificates referenced are in the path | `SIG_CONSTRAINTS_FAILURE` | Missing; only the first reference is read |
| **§5.2.8.4.2.2** signing time, only if constrained | `SIG_CONSTRAINTS_FAILURE` | Always: `NoClaimedSigningTime`, `ClaimedSigningTimeOutsideCertificate` |
| **§5.2.8.4.2.3**, **.4**, **.7** other attributes, only if constrained | `SIG_CONSTRAINTS_FAILURE` | No constraint, no finding; the values are exposed |
| **§5.2.8.4.2.5** content time stamps, only if constrained | `SIG_CONSTRAINTS_FAILURE` | Each has its own report |
| **§5.2.8.4.2.6** countersignatures, only if constrained | `SIG_CONSTRAINTS_FAILURE` | Each has its own report |
| **§5.3.4** 4) content time stamp after the expiry | `FAILED/EXPIRED` | The fact, from an untrusted TSA: `ExpiredBeforeContentTimeStamp` |
| **§5.3.4** 4) content time stamp after the revocation | `FAILED/REVOKED` | Missing |
| **§5.3.4** 6) value's algorithm already weak at a content time stamp | `INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE` | Missing |
| **§5.4.4** token validated as a basic signature, with TSA anchors | What §5.3 returns | Same findings as a signature; no chain nor revocation |
| **§5.5.4** 3) a) imprint | The token is dropped | Yes: `HashFailure` on the token |
| **§5.5.4** 3) b) best-signature-time | | Missing |
| **§5.5.4** 4) best-signature-time before `notBefore` | `FAILED/NOT_YET_VALID` | The fact, from an untrusted TSA: `NotYetValidAtSignatureTimeStamp` |
| **§5.5.4** 4) e) order of the time stamps | `TIMESTAMP_ORDER_FAILURE` | Yes, over every token that verifies, trusted or not: `TimestampOrderFailure` |
| **§5.5.4** 5) time-stamp delay, only if constrained | `SIG_CONSTRAINTS_FAILURE` | Missing |
| **§5.5.4** 6), 7) freshness and suspension again | `TRY_LATER` | Missing |
| **§5.5.4** 8) acceptance at best-signature-time | `CRYPTO_CONSTRAINTS_FAILURE_NO_POE` | Missing; the functions of `end_dates.rs` already take the time |
| **§5.5.4** 10) certificates and revocation data at the **current** time | `CRYPTO_CONSTRAINTS_FAILURE_NO_POE` | Missing |

Findings with no counterpart in the standard: `UnsupportedAlgorithm`, `WorkLimitReached`, `RevisionNotAnalysed`, `LockUnreadable`, `ManifestMemberNotGiven`, `WeakKey`, `TsaNameMismatch`, `SeveralSigningCertificateReferences`. `NoSigningCertificateReference` is allowed unless a constraint asks for the reference (§5.2.3.4 NOTE 2). Inference: the first three leave something unchecked, so they give `INDETERMINATE` with a custom diagnostic (§5.1.3), never `PASSED`.

## How §5.3 decides

The first that applies is returned; other orders are fine with the same result (§5.3.4 NOTE 1):

1. Format; signing certificate; validation context.
2. X.509 validation, whose result is **kept, not returned** (4). A validated content time stamp may turn it into `FAILED/REVOKED` or `FAILED/EXPIRED`.
3. Cryptographic verification (5). If it does not pass, its result is returned and hides the X.509 one. If it passes, an X.509 result other than `PASSED` is returned.
4. Signature acceptance (6), reached only if everything before passed.

`PASSED` with no help from a signature time stamp therefore takes, **all at the current time**: a chain to an anchor that is in force; every certificate not exempt from revocation checking shown not revoked by fresh data; the chain's constraints and algorithms accepted; the signing certificate and the revocation issuer's certificate within their validity; the digests and the value correct; and the signature's algorithms reliable. §5.3 ignores signature time stamps (Annex A.3.2).

Revocation is checked for every certificate in the chain unless the constraints exempt it, and the latest issued data wins (§5.2.6.4 4)). The data's issuance must fall within its issuer's validity (same step).

## What §5.5 does with each result of §5.3

Best-signature-time (BST) starts as the caller's time indication or, without one, the current time (§5.5.4 1)). Each signature time stamp that is `PASSED` under §5.4 and earlier lowers it.

| §5.3 returned | §5.5.4 | Outcome |
| --- | --- | --- |
| `PASSED` | 4) b) | BST before `notBefore`: `FAILED/NOT_YET_VALID`. Otherwise goes on |
| `REVOKED_NO_POE`, `REVOKED_CA_NO_POE` | 4) a) | Revoked at or before BST: unchanged. Revoked **after** BST: `FAILED/NOT_YET_VALID` if BST is before `notBefore`; goes on if before the expiry; else `OUT_OF_BOUNDS_NOT_REVOKED` |
| `OUT_OF_BOUNDS_NOT_REVOKED` | 4) d) | `FAILED/NOT_YET_VALID` if BST is before `notBefore`; goes on if before the expiry; else unchanged |
| `OUT_OF_BOUNDS_NO_POE` | 4) b) | `FAILED/NOT_YET_VALID` if BST is before `notBefore`; else **unchanged, whatever BST is** |
| `CRYPTO_CONSTRAINTS_FAILURE_NO_POE` on the value or a signed attribute | 4) c) | Goes on if every algorithm was reliable at BST; else unchanged |
| The same, on a certificate or revocation data | 10) | Unchanged: they are judged at the current time |
| `TRY_LATER`, not fresh | 6) | Freshness again at BST: goes on, or unchanged |
| `TRY_LATER`, on hold | 7) | Goes on if BST is before the suspension; else unchanged |
| Anything else, `REVOCATION_OUT_OF_BOUNDS_NO_POE` included | 2) | Returned as it is |

"Goes on" is not `PASSED` yet: the order of time stamps (4) e)), the delay (5), acceptance at BST (8, 9) and the algorithms of certificates and revocation data at the current time (10) follow.

### B-T with a revoked certificate

- Validated time stamp before the revocation, certificate not expired at that time: `TOTAL-PASSED` (4) a); Annex A.3.3).
- Time stamp after the revocation: `INDETERMINATE/REVOKED_NO_POE`. It is not `TOTAL-FAILED`: a signature time stamp only proves that the signature existed by then. Only a **content** time stamp after the revocation proves that it came later (§5.3.4 4)).

### B-T with an expired certificate

It depends on the revocation data, not only on the time stamp:

- Known not to be revoked: `OUT_OF_BOUNDS_NOT_REVOKED`, and a time stamp before the expiry gives `TOTAL-PASSED`. "Known" means that the CA still gives the status of expired certificates and it was checked, or that it assures the certificate was not revoked at signing time (§5.2.6.4 NOTE 8).
- Not known: `OUT_OF_BOUNDS_NO_POE`, which needs §5.6 (§5.5.4 NOTE 9).
- Data that was fresh at signing and no longer is: `TRY_LATER`, because freshness (step 4) comes before validity (step 7). §5.5.4 6) then checks freshness at BST and may reach `PASSED`.

### Algorithms

- RSA-2048 has 2026-12-31 as its last day in the built-in table. A later validation accepts an RSA-2048 **signer's key** if BST is earlier.
- It does not accept a certificate or revocation data **signed with** RSA-2048 (10)), nor lower BST with a token whose TSA uses it, since §5.4 judges the token at the current time. Only §5.6 recovers these. Inference from the clauses and the dates: under the default profile, from 2027-01-01 a chain issued with RSA-2048 is `INDETERMINATE` even at B-T.
- Step 10) does not mention trust anchors. RFC 5280 §6.1 does not verify an anchor's own signature, so it should be exempt (inference; DSS stops at the anchor when it checks revocation).

## Time stamps and countersignatures

- A token is a basic signature with its own anchors and, if given, its own policy (§5.4.4 1)). Its sub-indications are those of §5.3.
- A signature time stamp that does not pass is dropped and changes nothing, unless a constraint makes it mandatory; then its result is the signature's (§5.5.4 3) b)). Every dropped token still has to be reported with its result, because §5.6.3 5) starts from it.
- A validated content time stamp can only make things worse: `REVOKED`, `EXPIRED`, `CRYPTO_CONSTRAINTS_FAILURE` (§5.3.4) or `TIMESTAMP_ORDER_FAILURE` (§5.5.4 4) e)).
- A malformed attribute counts as absent (§5.2.8.4.1), so `NotTimeStampToken` stays with the time stamp.
- A countersignature is validated on its own, over the signature value. Without a constraint it "shall not" fail its parent (§5.2.8.4.2.6). ADR-0008 already does this.

## What the freshness checker needs (§5.2.5)

- **Inputs:** the revocation data, the certificate it is about, the validation time and the X.509 constraints.
- **Maximum age:** that of the constraints for that certificate. Without one, `nextUpdate − thisUpdate`. Without `nextUpdate` either, it fails.
- **Rule:** fresh if `thisUpdate > validation time − maximum age`, strictly. For OCSP it is the status's `thisUpdate`, not `producedAt` (NOTE 3).
- With a maximum of zero, only data issued **after** the validation time is fresh (NOTE 2): it always fails at the current time, and §5.5.4 6) can recover it at BST.
- It runs twice, at the current time and at BST, so it takes the time as a parameter. The result has to keep the data and certificate that failed, with the `nextUpdate` to suggest a retry (§5.2.6.4 4) a)).
- An OCSP response with no `nextUpdate` can never pass without a maximum age in the constraints.

## What is left to the validation policy

| Choice | Clause |
| --- | --- |
| Trust anchors, their sunset dates, and separate ones for time stamps | §5.2.6.4 1), 3); §5.4.4 1) |
| Whether a signing certificate that is an anchor passes at once | §5.2.6.4 1) b) |
| Shell or chain model | §5.2.6.4 4) |
| Which certificates skip revocation checking; certificate extensions that allow it are examples, not rules | §5.2.6.4 4), EXAMPLE 2 |
| Maximum age of revocation data, per certificate | §5.2.5.4 1) |
| Algorithms, key sizes and end dates | §5.1.4.3 |
| Signing time, attributes, countersignatures and content time stamps: any requirement at all | §5.2.8.4.2 |
| Whether a signature time stamp that does not pass is an error; time-stamp delay | §5.5.4 3) b), 5) |
| Using the claimed signing time as BST: the caller's decision, passed as the time indication | §5.5.2 NOTE 1, NOTE 2 |

The two signing-time findings are thus a constraint of ours. DSS's default policy also fails without the signing time and when it is outside the certificate's validity.

## What §5.6 will ask of these outputs

`TOTAL-PASSED` from §5.5 is final unless a constraint makes the archive time stamps mandatory (§5.6.3.4 3)), and so are the `FAILED` ones. Milestone (3) only works on eight `INDETERMINATE` results, and needs of each:

| Input of §5.6 | Clause | To keep from (1) |
| --- | --- | --- |
| The §5.5 indication and sub-indication, and those of every time stamp under §5.4 | §5.6.2.4.2; §5.6.3.4 3), 5), 7) | Both per node, dropped tokens included |
| Best-signature-time | §5.6.3.4 4) | Also when the result is `INDETERMINATE`; §5.5.4 only returns it with `PASSED` |
| Why `TRY_LATER`: not fresh, or on hold | §5.6.2.4.4 3), 5) | Two causes, two findings |
| Every weak algorithm, the material that uses it and its end date | §5.6.2.4.4 4) | The full list, not the first |
| Revocation time and reason, of the signer's certificate or a CA's | §5.6.2.2.4 2) b); §5.6.2.4.4 3) | Which certificate, when and why |
| All the revocation data, not only what was used | §5.6.2.2.4 2) a) | The caller's material, kept whole |
| A proof of existence for each object | §5.6.2.3.4 | An identity for each certificate, CRL, response and token: its bytes or their digest, not where it came from |

Also: a chain is judged at a time that is not the current one and moves with each certificate (§5.6.2.2), so the building blocks of (1) must take the time and never read it from the context. No sub-indication changes meaning in §5.6, so (3) replaces a verdict and touches no finding of (1).

## Where the text is unclear or wrong

1. **`TRY_LATER` skips the validity check.** §5.2.6.4 4) a) leaves before step 7), and §5.5.4 6) checks only freshness. By the letter, a signature time-stamped **after** its certificate expired can pass, if the revocation data was still fresh at that time. DSS's §5.5 process has no validity check on this path either. rades should compare BST with the certificate's validity on every path.
2. **Constraints are skipped after an X.509 failure.** §5.3.4 5) f) returns before acceptance (6), and §5.2.6.4 4) b) before the X.509 constraints (5). §5.5.4 NOTE 6 still assumes that the signature's were checked. §5.1.4.1 asks for all of them to be checked, so rades should do so before any "goes on".
3. **Annex A.3.6 contradicts §5.5.4** on `REVOKED_CA_NO_POE`: the example stops there, the clause goes on. The annex is informative, so the clause wins.
4. **`REVOKED_CA_NO_POE` can pass §5.5 without a proof that the signer's own revocation data predates the CA's revocation**, which §5.6.2.4.4 3) requires. The letter gives `PASSED`.
5. **No revocation data at all** has no explicit result. Under §5.2.6.4 4) e) it is `CERTIFICATE_CHAIN_GENERAL_FAILURE`, which §5.5 does not continue from; Table 6 describes `TRY_LATER` in words that would fit too. DSS returns the former.
6. **Boundaries.** The text says "before the expiration date"; a certificate is valid through `notAfter` in RFC 5280, and DSS includes it. `valid_at` in `acceptance.rs` does too.
7. **`NO_CERTIFICATE_CHAIN_FOUND_NO_POE`** has rules in §5.6.2.4.4 3) but is not among the results §5.6.3.4 3) continues from. It only matters with sunset dates, for (3).

## Recommendation

1. **Derive the verdict from the findings, per node of the signer tree**, following the order of §5.3.4 and then the table of §5.5. Findings stay as facts and are all reported; the verdict picks among them. ADR-0008's rule against aggregating holds between nodes: a parent takes nothing from its countersignatures.
2. **Report, with the verdict:** indication, sub-indication, process used, best-signature-time and where it comes from, chain, validation data used, constraints applied and checks disabled. Always run §5.5: with no time stamp nor time indication it gives what §5.3 does, except for a signing certificate not yet valid, which becomes `FAILED/NOT_YET_VALID`.
3. **Give each new finding its data from the start**: the certificate, the revocation time and reason, the revocation data, `nextUpdate`. Not fresh and on hold are different findings. A unit variant cannot gain fields later without a break.
4. **Identify material by the digest of its bytes.** `Material` is `Copy`, so its new variants for a CA certificate or revocation data must be too: a fixed-size digest is, a `String` is not.
5. **Take the time as a parameter in every building block**, and add best-signature-time to `JudgedAt`.
6. **Let only validated time stamps reach the verdict.** The current chronology findings stay as claims of any TSA.
7. **Close gaps 1 and 2 on the strict side**, and follow the letter in 3, 4 and 5.
8. **Constraints for (1):** anchors (separate ones for TSAs), shell model only, maximum age, whether revocation is required, algorithm end dates and an optional time for the signature's existence. The claimed signing time is never used as BST unless the caller passes it. Set a default maximum age at least for data without `nextUpdate`, or it always ends in `TRY_LATER`.

### Rejected

- **Replacing the findings with DSS-style indications.** It loses the simultaneous facts (weak and expired and revoked) that §5.6 needs, and undoes ADR-0008.
- **Implementing §5.3 alone in (1).** Every signature by a certificate revoked later would be `INDETERMINATE` with its time stamp in sight.
- **Stopping at the first failure**, as the text does. It is allowed, but hides the rest from the caller and from §5.6.
- **Passing an expired certificate at B-T whenever the time stamp is earlier.** §5.5.4 4) b) forbids it without knowing the certificate was not revoked.
- **Following the letter in gap 1.** It accepts signatures time-stamped after the expiry.
- **Using the claimed signing time as BST by default.** It is the signer's word (§5.5.2 NOTE 1), and could also turn a wrong clock into `TOTAL-FAILED/NOT_YET_VALID`.

## Not verified

- TS 119 172-1 (Table A.2), RFC 5280, RFC 6960 and RFC 3161 were not reopened: what is said of them comes from EN 319 102-1 or, for RFC 5280's `notAfter` and anchors, from general knowledge.
- The RSA-2048 date comes from `end_dates.rs`, not from TS 119 312 again.
- DSS's behaviour was read in its source, not run. The cases for gaps 1, 2, 4 and 5 need the oracle. Its policy here only warns when revocation data is missing, so (1) has to change that.

[EN102-1]: https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf
