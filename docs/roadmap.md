# Roadmap

Milestones in the order they are built: from easiest to hardest, with PAdES (M7 to M9) and XAdES (M10 and M11) moved ahead of ASiC and JAdES, and the verdict (M16a) ahead of B-LT (ADR-0001). The numbers do not follow the order. Each one lists the items it closes by their ID in [the standards inventory](research/ades-standards-inventory.md#inventory-checklist), which holds the description and the source of each; every ID lands in exactly one milestone or in [Not planned](#not-planned).

## Done means

A format item is done when:

1. it signs in two phases (O-01) with reproducible output (B-36);
2. DSS validates it at its level with `TOTAL_PASSED` (C-13);
3. the ETSI Signatures Conformance Checker reports no error (C-12);
4. every *shall* row of its requirements matrix is covered, and every *should* and *may* row names a test or its milestone;
5. AutoFirma's signatures of the same kind verify in rades, and rades' in AutoFirma (C-14), when AutoFirma has the format;
6. from B-LT on, rades validates the signatures of that level, its own and DSS's, as a validation item asks;
7. the conformance table of the README shows it, in the PR that closes it.

A validation item is done when:

1. every finding it can report has a test with a generated signature that produces it, and a correct signature reports no finding but, with no trust anchor, the missing chain;
2. on every case the DSS oracle runs, rades agrees with DSS, with the generated root trusted: no finding where DSS gives `TOTAL_PASSED`, and the finding that matches DSS's sub-indication where it gives one. From M16a on, given the same anchors and revocation data, rades gives DSS's indication and sub-indication, or the manifest says why not, and a correct signature is `TOTAL-PASSED` with no finding;
3. its findings are reproducible under the injected time (B-36);
4. a signature that fails to verify is still read;
5. the conformance table of the README shows it, in the PR that closes it.

## Milestones

### M0. Harness

The oracles and the API shape, before any format: a generated test PKI, DSS in the CI, the conformance checker and the AutoFirma round-trip.

With no format yet, each oracle is proven on a third-party signature and a tampered copy; every format then exercises the oracles, and B-36, through [Done means](#done-means).

O-01, B-36, C-12, C-13, C-14

### M1. CMS and CAdES B-B

DER and CMS, the first signed attributes, and the hashes and signature algorithms everything else reuses.

B-01, B-02, B-03, B-04, F-01, F-02, F-03, F-53, A-01, A-02, A-04, A-05, A-06, A-13, C-01, C-03

A-06 covers P-256, P-384 and P-521 here; brainpoolP256r1 and brainpoolP384r1 come with M13a, where verifying foreign signatures needs them; brainpoolP512r1 and FRP256v1 have no RustCrypto crate and are reported unsupported.

### M2. Signed attributes and policies (EPES)

What the Spanish sites ask for: the AGE policy, commitment types, roles and place.

B-08, B-09

Done for CAdES, which rFirma can move to rades: `sign` under the AGE policy, with a policy store. The location, roles, commitment types and content time stamp (B-05, B-06, B-07, B-11) are done for CAdES too, for XAdES in M11, and are done for JAdES in M6; F-52 waits in M7.

### M3. Time stamps and B-T

The RFC 3161 client, shared by every format from here on.

B-12, F-04

Done: `rades::time_stamp` builds the request and checks the response, and CAdES reaches B-T. O-11 is done for PAdES, XAdES and ASiC too and for JAdES in M6, and B-13 in M13a.

### M4. CAdES co-signatures and countersignatures

O-02, O-07

Both are done.

### M7. PDF engine and invisible PAdES B-B

First wall: a PDF parser and incremental writer that survive real-world files. Certification and the checks before signing come with it.

B-23, B-24, F-19, F-52, O-05, O-16, O-17, O-19, O-20, O-22, C-07, C-08

Done for invisible signatures: opening a PDF with any kind of cross-reference section and signing it at B-B in a new invisible field (B-23, B-24, F-19, O-05, O-19, O-20, O-22), certifying it and respecting its certification (O-16, O-17), applying and respecting field locks, and the AGE policy (F-52). The ETSI conformance checker reports no error (C-07, C-08 for B-B and B-T). Its requirements are in [the PAdES matrix](pades-bb-matrix.md). Visible signatures and encrypted PDFs are in M8.

### M9. PAdES B-T

Built with M7, from one spec.

F-20, F-21, B-26, O-11

Done: a signature time stamp in the space a signature reserved (F-20), and a document time stamp (F-21, B-26). O-11 is done for PAdES; for JAdES it is in M6.

### M8. Visible PAdES and encrypted PDFs

The stamp and the standard security handler. rFirma can move PAdES signing here.

O-18, O-21, B-28

Done: opening encrypted PDFs with the password of the user or of the owner and signing them under their own encryption and permissions (O-21); visible signatures with text, a rubric or both, on one or several pages, upright on turned pages, with the checks, the preview and the PDF/A query before signing (O-18, B-28). Left out on purpose: revision 5 and public-key handlers, SASLprep, CMYK rubrics, the EXIF orientation and fonts other than Courier. Its requirements are in [the PAdES matrix](pades-bb-matrix.md) and [the encrypted matrix](pades-encrypted-matrix.md).

### M10. XML engine

Second wall: a parser that keeps what C14N needs, the C14N variants and the transforms.

B-19, B-20, B-21, B-22

Done: the reader, the six canonicalizations (B-19, B-20) and the algorithm URIs (B-22). B-21 is done in part: the engine creates canonicalization, base64, `enveloped-signature` and one fixed XPath Filter 2.0 filter, and recognizes the known spellings of "leave out the signatures" in XPath 1.0 and Filter 2.0. General XPath and general Filter 2.0 wait for a real file that needs them, XSLT is never run, and the OOXML relationship transform waits until rades handles OOXML. Each is a row of [the XAdES matrix](xades-bb-matrix.md).

### M11. XAdES B-B and B-T

Every packaging, co-signatures and countersignatures.

F-09, F-10, F-11, F-12, F-13, F-14, O-03, O-08, O-09, C-05, C-06

Done: XAdES B-B and B-T in the four packagings, with co-signatures, both countersignatures, content time stamps, the AGE 1.9 recipe (F-52, ADR-0005) and the optional properties (B-05, B-06, B-07, B-09, B-11 for XAdES, with the certified attributes left out), and augmentation to B-T (O-11 for XAdES). Its requirements are in [the XAdES matrix](xades-bb-matrix.md), which also names every case of TS 119 134-2 for B-B and B-T, covered or excluded (C-05, C-06). The level is complete (⭐). Reading signatures is in the same module; deciding whether they are valid is M13c.

### M5. ASiC baseline

The ZIP container and its manifests, with CAdES and XAdES in the three forms EN 319 162-1 gives levels: ASiC-S with CAdES, ASiC-S with XAdES and ASiC-E with XAdES. rFirma can move CAdES-ASiC-S and XAdES-ASiC-S here. ASiC with XAdES was M12b until XAdES existed.

B-32, F-40, F-41, F-42, O-06, C-09, C-10

Done: ASiC-S with CAdES, ASiC-S with XAdES and ASiC-E with XAdES at B-B and B-T, created, opened, co-signed (O-06) and augmented to B-T (O-11 for ASiC), over a private ZIP engine (B-32, ADR-0006). Its requirements are in [the ASiC matrix](asic-bb-matrix.md), which also names every case of TS 119 164-2 for B-B and B-T in these forms, covered or excluded (C-09, C-10). The level is complete (⭐). rades also opens and co-signs AutoFirma's ASiC-S (the reading side of C-14). B-LT and B-LTA come with M14 and M15. Deciding whether a container is valid is M13a for ASiC-S with CAdES, M13c with XAdES and M13d for ASiC-E with CAdES.

B-33 is only partly here: an `ASiCManifest` is recognized when opening, and creating one belongs to ASiC-E with CAdES and the time-stamp containers (M5b). `ASiCArchiveManifest` waits for M15. C-09 and C-10 cover the baseline cases; the additional ones are in M13d for validating ASiC-E with CAdES and in M5b for the rest.

### M5b. Additional ASiC forms

The forms EN 319 162-2 adds with no baseline level: creating ASiC-E with CAdES, and the containers that hold only a time stamp. Left out of M5 (2026-12-18) because a level cannot be complete without requirements to check, and rFirma uses neither. Validating ASiC-E with CAdES (F-43) is M13d.

F-44, F-45

### M6. JAdES

JWS with AdES headers. Public bodies must accept it from 2027-02-23 (CIR 2026/248). It is also where the optional attributes already done for CAdES (B-05, B-06, B-07, B-11) meet a second format.

B-05, B-06, B-07, B-11, B-29, B-30, B-31, F-29, F-30, F-31, F-32, F-33, F-34, F-38, F-39, O-04, O-10, O-11, A-07, C-11

Done: JAdES B-B and B-T, in compact, flattened and general JSON, attached, detached, unencoded and with `sigD`, read from any source, co-signed (O-04), countersigned (O-10) and augmented to B-T (O-11 for JAdES), with the optional attributes (B-05, B-06, B-07, B-11 for JAdES). A-07 and F-32 are done in part: Ed448 and `sigD` by `HttpHeaders` are out. Its requirements are in [the JAdES matrix](jades-bb-matrix.md), and the ETSI conformance checker reports no error (C-11). The level is complete (⭐). Deciding whether a JWS is valid is M13a.

### M12a. FacturaE

A recipe over the XAdES API of M11: inclusive C14N 1.0, a policy by URI with a SHA-1 hash, a signed `KeyInfo` and the enveloped form alone. rFirma can move FacturaE here.

F-50

Done: B-B and B-T, enveloped, in versions 3.2, 3.2.1 and 3.2.2, with the signer's role. Its requirements are in [the FacturaE matrix](facturae-matrix.md). F-51 (XAdES-X-L) waits in M18.

### M13a. Reading and verifying CMS and JWS signatures

Basic validation at the current time, with no trust anchor and no long-term material, for CAdES, the signatures of a PDF, ASiC with CAdES and JAdES. Each signature, countersignature and time stamp gets typed findings, named after EN 319 102-1's sub-indications where one exists, and no indication. A signature that fails to verify is still read. rFirma can stop reading and verifying these through the Java bridge.

V-01, V-02, V-06, V-07, V-08, B-13, A-03, A-14

V-01, V-06 and V-07 for XAdES are in M13c. Of the X.509 checks (V-05, M16a), only the signing certificate's validity at the current time is here. The `/ByteRange` coverage of V-28 is here, as a format failure; the rest of V-28 is in M13b, but its VRI keying, in M14. A-06's brainpool curves and A-07's Ed25519 are verified here. A-14 starts with SHA-1, which some legacy relying parties still ask for: DSS must report `CRYPTO_CONSTRAINTS_FAILURE_NO_POE` for it and nothing else.

Done: V-01, V-02, V-06, V-07, V-08, B-13, A-03 and A-14, with `validate` for CAdES, PDF, ASiC with CAdES and JAdES. Where rades differs from DSS on purpose, an exception to point 2 of [Done means](#done-means), the manifest says why on a `#rades-verdict` or `#rades-time-stamp` line or, for a missing `message-digest` and A-14's SHA-1, in the verdict column.

### M13b. PDF revisions

What changed in a signed PDF after each signature, and whether its certification and field locks allowed it.

V-28, O-24

How a change is judged is in ADR-0009. The VRI keying of V-28 is in M14. Instead of point 2 of [Done means](#done-means), each case states the kinds of change DSS sees, and each difference from rades has its reason. O-24 only informs: what the certification and field locks forbid is already refused.

Done: V-28 and O-24, with `pades::Document::revisions_after_signing` and the findings about changes of `validate`. Its requirements are in [the PAdES validation matrix](pades-validation-matrix.md).

### M13c. XAdES verification

M13a's findings for XAdES, FacturaE and ASiC with XAdES: V-01, V-06 and V-07 for XAdES. The report also says what each signature covers and leaves uncovered, as a fact and not a finding (ADR-0008). The signing time and the signing certificate of XAdES 1.1.1 and 1.2.2 are decoded here; the rest of those versions waits in M18. Documents in ISO-8859-2, ISO-8859-15 and windows-1252 are opened too.

General XPath and general Filter 2.0, the rest of B-21, are left out (ADR-0004): a reference that needs them is reported as unsupported. XSLT is never run. **With M13c, rFirma no longer needs the Java bridge for signing or reading signatures.**

Done: V-01, V-06 and V-07 for XAdES, with `validate` for XAdES, FacturaE and ASiC with XAdES, and the coverage of each signature. Where rades differs from DSS on purpose, an exception to point 2 of [Done means](#done-means), the manifest says why on a `#rades-verdict` or `#rades-time-stamp` line.

### M13d. Validating ASiC-E with CAdES

The findings of M13a for the form of ASiC that has none: each CAdES signature is judged over the `ASiCManifest` whose `SigReference` names it, and the digests of that manifest over the data objects. CIR 2026/248 names this form for public bodies to accept. It needs nothing from M16a, so the two can be built in parallel.

F-43, B-33

Creating the form is in M5b, and `ASiCArchiveManifest`, the rest of B-33, in M15.

Done: F-43 and the `ASiCManifest` half of B-33, with `validate` for ASiC-E with CAdES, the time stamps an `ASiCManifest` names included. Its requirements are in [the ASiC-E with CAdES matrix](asic-e-cades-validation-matrix.md). Where rades differs from DSS on purpose, an exception to point 2 of [Done means](#done-means), the manifest says why on a `#rades-verdict` line.

### M16a. Chain, revocation, constraints and verdict

Third wall: EN 319 102-1 §5.2.4 to §5.5 in every format. The caller gives trust anchors, constraints and revocation data, and each signature gets its indication, at B-T too. rades builds the OCSP request, checks OCSP responses and CRLs, and says what is missing and at which URL; fetching is the caller's, as with time stamps.

B-14, B-15, B-17, B-18, V-03, V-04, V-05, V-09, V-10, V-16, V-17, A-12

The validation material a signature carries is read in M14. The anchors of B-17 come from the caller here, and from trusted lists in M17. DSS's policy goes back to failing on missing revocation data here.

Done: B-14, B-15, B-17, B-18, V-03, V-04, V-05, V-09, V-10, V-16, V-17 and A-12, with a verdict for every signature, countersignature and time stamp of every format. Fetching is the caller's, `caIssuers` and CRL downloads included (ADR-0010). The sub-indications that only past validation or a signature policy give wait in M15 and M16b. Where rades differs from DSS on purpose, an exception to point 2 of [Done means](#done-means), a `#rades-verdict` or `#rades-time-stamp` line of the manifests and of `tests/revocation/cases.tsv` says why: mostly what DSS only warns of, such as a change that is not allowed or time stamps out of order, and what rades does not compute. Two differences have no case there: rades holds revocation data without `nextUpdate` fresh for 24 hours, where DSS does not hold it fresh, and `certHash` does not make the data of an expired certificate count. Path validation also runs NIST's PKITS (`just pkits`).

### M14. B-LT

Validation material in every format: augmenting to B-LT, and validating with the material a signature carries.

B-16, B-25, F-05, F-15, F-22, F-35, O-12, O-15

The VRI keying of V-28 is here, where rades first reads the validation data of a PDF. B-LT for ASiC (F-40, F-41, F-42) is here too.

### M15. B-LTA and long-term validation

Archive time stamps, created and renewed, and EN 319 102-1 §5.6, which validates with them: proofs of existence and past validation. CAdES `archive-time-stamp-v3` is the hardest structure of all formats; PAdES is the easiest LTA.

F-06, F-16, F-17, F-23, F-36, O-13, O-14, V-11, V-12, V-13, V-14, V-15

B-LTA for ASiC (F-40, F-41, F-42) and `ASiCArchiveManifest` (B-33) are here too.

### M16b. Signature policy

Whether a signature follows the policy it names: its hash, and the rules of AGE and FacturaE. It needs only M16a, so it can move ahead of M14.

V-29

### M17. Trusted lists and qualified status

What turns "valid" into "qualified": LOTL, national lists, QCStatements and the legal validation profile of CIR 2025/1945, with the ETSI validation report and the requirements on validation applications. Trusted-list anchors for B-17 come here.

V-18, V-19, V-20, V-21, V-22, V-23, V-24, V-25, V-26, V-27, V-30

### M18. Legacy forms

Validating and augmenting what is already out there: TS 101 733/903, PAdES Basic, TS 103 17x (must validate until 2028-02-23), the extended and deprecated forms, and long-term FacturaE (XAdES-X-L).

L-01, L-02, L-03, L-04, L-05, L-06, L-07, L-08, F-07, F-08, F-18, F-37, F-51, A-08, C-02, C-04

### M19. Post-quantum and newer algorithms

TS 119 312 V2.1.1 says verifiers "shall support" ML-DSA and SLH-DSA.

A-09, A-10, A-11, B-27

### M20. Remote signing

A CSC client as one more signer behind the two-phase API.

R-01

## Ongoing

C-15: ETSI Plugtests, whenever one covers a format already done.

## Not planned

| IDs | Why |
| --- | --- |
| F-24 | PDF 2.0 in PAdES is a draft (EN 319 142-1 V1.3.0); revisit once published. Until then a PDF 2.0 file is signed under the 1.7 rules, with no level claimed. |
| F-25 | Not baseline, and nobody in our scope creates it. `adbe.pkcs7.detached` signatures are read in M7. |
| F-26 | The PAdES-E profiles are not baseline and have no user in our scope. |
| F-27 | XAdES inside PDF (XFA) is deprecated by ISO 32000-2 and nobody in our scope uses it. |
| F-28 | A document time stamp on a PDF with no signature is another profile, with no user in our scope. |
| F-46, F-47, F-48, B-34 | Evidence records are a preservation-service concern, not a signer's. |
| F-49 | CB-AdES (CBOR/COSE) is new (2026-03) and has no consumer yet. |
| B-10 | Machine-readable policies: Spanish policies are PDFs identified by hash; nothing parses them. |
| B-35 | S/MIME wrapping is informative and outside signing documents. |
| O-23 | Batch signing is orchestration over O-01 and belongs to the consumer (rFirma). |
| R-02 | Remote validation is a service protocol; rades validates locally. |
