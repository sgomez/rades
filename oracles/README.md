# Oracles

Java programs, run with JBang outside the crate, that judge rades' signatures with other implementations. `just oracles` runs them all; the `oracles` CI job runs it on Linux on every PR.

The seam is a directory of signatures with a `manifest.tsv` (and any `manifest-*.tsv` beside it, read as one): one line per signature, `file indication level [content]`, the verdict as DSS's simple report names it (`TOTAL_PASSED CAdES-BASELINE-B`) and, for a detached signature, the file it signs, relative to the manifest (`digest:SHA-256:<file>` makes DSS validate through a `DigestDocument` of that file's digest; AutoFirma reads the file). A suffix, `TOTAL_FAILED:HASH_FAILURE`, pins DSS's sub-indication. A line `#dss-signatures <file> <passed> <failed>` says how many signatures DSS finds in the file, countersignatures included, and how many of them pass and fail; without it there must be exactly one. Its file takes no suffix. When its signatures have different levels, the level column lists one for each (`CAdES-BASELINE-B,CAdES-BASELINE-T`) and that line is left out; if their indications differ too, the indication column lists one for each, in the same order (`TOTAL_FAILED,TOTAL_PASSED` over `PDF-NOT-ETSI,PAdES-BASELINE-B`), and AutoFirma drops suffixes and expects the file to fail if any is `TOTAL_FAILED`. A line `#dss-commitment <file> <oid>[,<oid>]` makes DSS also report those commitment types for the file. A line `#dss-content-time-stamp <file> intact|broken` says whether DSS finds the imprint of the file's content time stamp to be that of the content; a file without one is neither. A line `#dss-time-stamp <file> <type> <indication>[:<sub-indication>]` gives a token's verdict, with DSS's name for its type (`SIGNATURE_TIMESTAMP`); those of one file and type cover every such token, or `absent` if DSS reads none. A line `#password <file> <password>` gives the password that opens an encrypted PDF: `Dss.java` and `AutoFirma.java` open the file with it, and `ComparePades.java` also has DSS sign with it. Those in `tests/pades` are the owner's, since DSS needs the permission to sign. A line `#rades-verdict <file> <verdict> <reason>` gives what rades finds where it differs from DSS on purpose, and `#rades-time-stamp <file> <type> <verdict> <reason>` of a token. Each oracle checks every entry of every directory and fails naming each signature whose verdict differs. A new directory is one more argument in the `oracles` recipe.

## DSS

`dss/Dss.java` validates with DSS 6.5.1, offline: it trusts only `tests/pki/root.crt`, with no LOTL, AIA, OCSP or CRL, and is handed `tests/pki/intermediate.crt` to build the chain of signatures that embed only the signer certificate. `dss/policy.xml` is DSS's default policy with missing revocation data lowered from FAIL to WARN, so B-B and B-T pass until M14 brings OCSP and CRL, and with `EdDSA` enabled among the signature algorithms, which the default leaves out (not referenced by ETSI or SOG-IS), so a sound Ed25519 JWS passes rather than being indeterminate. DSS names the level from the attributes alone, so `Dss.java` reports as B-B a B-T with a signature time stamp DSS does not pass.

`dss/policy.xml` only warns when a later revision breaks a certification (`DocMDP`) or a lock (`FieldMDP`, `SigFieldLock`), so the verdict stays `TOTAL_PASSED`. `Dss.java` reads those warnings, and the others of `PDF_WARNINGS`, for every signature, and fails on any difference from those the manifest expects. To expect some, add a line `#dss-warnings <file> <warning>[,<warning>] <field>`, with the constraint names of the policy and the full name of the signature's field: one line for each signature that has any. `tests/pades/field-after-lock.pdf` triggers the three. DSS does not see every breach: a new value in a locked field breaks a `/P` that forbids it but not the lock on the field, and signing a locked empty field warns of nothing, so the tests of rades check those.

`dss/Compare.java` signs the cases of `tests/integration/dss_cades_bb.rs` with DSS, with the same key, time and options, and compares every field with rades' signature in `tests/dss`. It leaves out only the signature value. For the cases of `tests/integration/dss_cades_bt.rs`, DSS instead adds the tokens of `tests/tsa` to the signature rades started from. A difference fails unless `EXPECTED` gives its reason.

The comparison decodes both CMS structures and lists their fields: version, digest algorithms, encapsulated content, certificates, and per signer the identifier, algorithms and every signed and unsigned attribute, with the fields of each countersignature listed as those of a signer. A field present on one side only counts as a difference. To add a case, add its test in `tests/integration/dss_cades_bb.rs`, its line in `tests/dss/manifest.tsv` and its `Case` in `Compare.java`; `just bless` writes the golden vector.

`dss/ComparePades.java` does the same with the PDFs of `tests/pades`. The last revision of each one is rades' signature; DSS signs what comes before it and the program compares every entry of the signature dictionary and of the field, the `/Fields` and `/SigFlags` of the form, the `/Extensions` and `/Perms` of the catalog, and every field of the CMS but the signature value. What has to differ is checked against its own PDF instead: the `/ByteRange` leaves out only `/Contents`, and the `message-digest` is that of the bytes it covers. Each entry of `EXPECTED`, in `PadesDifferences.java`, has what DSS and rades write, as regular expressions, and the reason; anything else in that field still fails. To add a case, add the golden vector, its line in `tests/pades/manifest.tsv` and its `Case` in `ComparePades.java`, with the options DSS needs to sign the same.

`dss/CompareXades.java` does the same with the XAdES signatures of `tests/xades`: DSS signs each case of `tests/integration/dss_xades_bb.rs` with the same key, algorithm, time, content, MIME type, canonicalizations and, for an enveloped signature, the same transforms, and both signatures are compared element by element (`XadesFields.java`). Each field is an element's path within the signature, its attributes and its text, plus the XML declaration and where the signature stands. `Id` values count as `*`, a same-document URI as the path of what it points to, and a digest over part of the signature as a node-set is left out, since it covers `Id` values; the signature value is left out too. A digest whose last transform is base64 is that of the content alone, so it is compared. `XadesDifferences.java` lists the accepted differences, each a regular expression over `<case>: <field>` with its reason: the XML declaration (DSS serializes again with `standalone="no"`, rades keeps the input's bytes, ADR-0004), `IssuerSerialV2` (EN 319 132-1 says it should not be present), the order of the references with a signed `KeyInfo` (#239), and `CommitmentTypeId/Description` (rades writes the URI only). Any other difference fails. To add a case, add its test in `tests/integration/dss_xades_bb.rs`, its line in `tests/xades/manifest.tsv` and its `Case` in `CompareXades.java`; `just bless` writes the golden vector. A co-signature case gives DSS rades' first signature to co-sign, and both signatures are compared; DSS refuses to co-sign a signature with an `enveloped-signature` transform, as AutoFirma's are, even when an XPath leaves out every signature after it. A co-signature of a detached signature is compared with what DSS signs over the same content, alone (`XadesFields.ofLast`), and where it stands is an accepted difference: rades puts it in the root that holds both signatures. DSS cannot wrap an enveloping signature and its co-signature in a new root, so those are not compared. A B-T case of `tests/integration/dss_xades_bt.rs` gives DSS the B-B signature rades started from and the same tokens of `tests/tsa` (`XadesExtension.java`), and DSS extends it to B-T; DSS time-stamps every signature and never a countersignature, so the cases with a countersignature, a second time stamp or a tampered copy are not compared. An individual time stamp case (`XadesIndividualStamps.java`) gives DSS the same tokens of `tests/tsa` and the same references to include; the `Include` elements match DSS's, form and attributes. DSS serializes AutoFirma's signatures again and drops the namespace declarations it finds redundant, an accepted difference. A countersignature case (`XadesCountersigns.java`) gives DSS the same input to countersign its last signature in document order; DSS countersigns enveloped only. Its own `EXPECTED` records DSS's bug: with an inclusive canonicalization and namespaces other than `ds` in scope of the countersigned `SignatureValue`, DSS digests it wrongly and its own countersignature fails its own validation; and AutoFirma's redundant `ds` declarations, which DSS drops when it serializes the document again.

DSS does not take a UTF-16 document as XML: `CompareXades.java` gives it the same document in UTF-8, which has the same canonical form, and `Dss.java` validates every `.xml` file as XML whatever its first bytes.

`dss/GenerateXades.java` makes the XAdES signatures of `tests/xades-foreign`, which rades reads; it is run by hand and is not part of `just oracles`.

`dss/Corpus.java` judges what `just dss-pdfs <DSS checkout> <directory>` writes: rades' B-B signature over each PDF of the checkout's `dss-pades/src/test/resources`, and a document time stamp over that. It prints the totals, and every earlier signature whose verdict, level or warnings changed. The encrypted ones are opened with the passwords of DSS's own tests; one whose permissions allow only the fields it has is signed in an empty one, with no document time stamp. DSS's PDFs are never committed, so it is not part of `just oracles`. A level that rises, and the time stamp itself, do not count as changes.

## DSS and ASiC

`dss/CompareAsic.java compare tests/pki tests/asic` has DSS build each case of `tests/asic/cases.tsv` (format in [`tests/asic/README.md`](../tests/asic/README.md)), co-signing or augmenting rades' container where the case does, and compares both containers: entry names and order, each entry's compression method, `mimetype`, `manifest.xml` and any `ASiCManifest` element by element, the inner CAdES as `Compare.java` and the inner XAdES as `XadesFields.java` list their fields, and the SHA-256 of every other entry. ASiC-E signature files pair in archive order. A case DSS cannot build fails, and so does any difference `AsicDifferences.java` does not accept:

| Field | DSS | rades | Why |
| --- | --- | --- | --- |
| Signature file name in ASiC-E | `signatures001.xml` | `signatures1.xml` | The standard allows both |
| Entry order in ASiC-E | signature file before `manifest.xml` | `manifest.xml` first | Only `mimetype` is ordered |
| XML declaration | serialized again | rades's own | As in the XAdES comparison |
| `IssuerSerialV2` | present | absent | EN 319 132-1 says it should not be present |
| `CommitmentTypeId/Description` | present | absent | rades writes the URI only |
| Non-ASCII names in `ds:Reference/@URI` | IRI | percent-encoded | RFC 3986: the same name once decoded |
| Data objects added in O-06 | left out of `manifest.xml`; existing types guessed from the extension | listed, with the caller's types | DSS's limits |

`Dss.java` validates each container of `tests/asic` through its `manifest*.tsv`, at the lowest level of its signatures.

`CompareAsic.java selftest tests/pki oracles/dss/policy.xml`, in `just oracles`, checks the oracle without rades: DSS signs, validates and compares cases of its own. It then rewrites one of DSS's containers as rades writes it, which the comparison accepts, and with one other change each (`AsicMutations.java`), which it fails.

Oracle limits, recorded, not worked around in rades:

- **XAdES at B-T is compared only through augmentation** (`augment-of`): DSS's `Id`s change what it signs, and so the time stamp. Built in one step, only a CAdES B-T with RSA PKCS#1 v1.5 is compared. `compare` fails any other by name.
- **A CAdES co-signature by the same certificate twice is not compared**: `Fields.java` keys signers by serial number. `compare` fails it by name.
- **Byte-for-byte copying is judged by the corpus recipe**, not by DSS, which rewrites every entry.

The requirements matrix is [`docs/asic-bb-matrix.md`](../docs/asic-bb-matrix.md).

## DSS and JAdES

`dss/CompareJades.java compare tests/pki tests/jades` has DSS build each case of `tests/jades/cases*.tsv` (format, how DSS builds the same and the oracle limits in [`tests/jades/README.md`](../tests/jades/README.md)), co-signing, countersigning or augmenting rades' JWS where the case does, and compares both JWS field by field (`JadesFields.java`): each protected and unprotected header member, each `etsiU` component decoded with its encoding, the payload, the serialization and its members, and a `cSig` as a JWS of its own. Member order, whitespace and signature values are not fields. A case DSS cannot build fails, and so does any difference `JadesDifferences.java` does not accept; each entry there names the field, the reason and which values may differ:

| Field | DSS | rades | Why |
| --- | --- | --- | --- |
| `srCms` commitment | id with DSS's own `desc` | id alone | `desc` is optional; the id is checked by `Dss.java` through `#dss-commitment`. Any other difference in `srCms` fails |
| `sigPSt` `sigPolDoc` | padded base64 | unpadded base64url | the document is the same; TS 119 182-1 says base64url. Any other difference in `sigPSt` fails |
| `x5t#o` `digAlg` | DSS's short name (`S384`) | IANA registry name (`sha-384`) | TS 119 182-1 5.2.2.2 asks for the IANA "Named Information Hash Algorithm Registry"; `digVal` and the rest must match. DSS writes `x5t#S256` for SHA-256, which the TS reserves to it, so `x5t-o` cases use SHA-384 and SHA-512 |
| `sigD` `ctys` | the media type of each document, `octet-stream` for one it does not know | absent | `ctys` is optional and rades has no media type to give. Any other difference in `sigD` fails |

`Dss.java` validates each JWS of `tests/jades` through its `manifest*.tsv`, a `.json` or compact `.jws` file like any other signature.

`CompareJades.java selftest tests/pki oracles/dss/policy.xml`, in `just oracles`, checks the oracle without rades: DSS signs cases of its own covering every column and option, `Dss.java` validates them, and the comparison passes them against themselves, written again with other member order and whitespace, and with each accepted difference made; it fails one change for each column and option of every case (`JadesMutations.java`), a commitment id changed with its `desc` left out among them.

`just dss-jades <DSS checkout>` opens every JWS of the checkout's `dss-jades/src/test/resources/validation` (`tests/integration/dss_jades.rs`) and matches it with what DSS's own test of the file expects: open clean, open with the defects of a file DSS finds not ETSI or structurally invalid, refused, or without signatures (DSS reads none in a JWS whose `signatures` is empty; rades refuses it). It prints the totals and the reason of each mismatch; the floor is 61 of 62, the one mismatch a non-string payload, which DSS opens and rades refuses on purpose, and the 11 files above B-T open with their LT and LTA components raw. DSS reads `nbf` in `crit` as a header it does not understand, and rades as a claim no JAdES specification defines, a defect. DSS's files are never committed, so it is not part of `just oracles`.

The requirements matrix is [`docs/jades-bb-matrix.md`](../docs/jades-bb-matrix.md).

## veraPDF

`verapdf/VeraPdf.java` runs veraPDF 1.28.2 over `tests/pdfa`: PDF/A files made by `tests/integration/pdfa.rs`, one for each part of the standard, before and after an invisible signature. A manifest line says `file flavour PASS` or `file flavour FAIL <rule>[,<rule>]`, so both a regression and a fix of conformance are seen.

## AutoFirma

`autofirma/AutoFirma.java` verifies with AutoFirma 1.8.2 (`es.gob.afirma:afirma-crypto-*`, on Maven Central). Its `verify` checks the signature's cryptography and the certificate's validity dates, not the chain, so DSS stays the validity oracle. It reads the same manifests: `TOTAL_PASSED` expects `OK`, `TOTAL_FAILED` expects `KO`, and the level column is DSS's. Any other indication is skipped, and so is a signature a manifest line `#autofirma-skip <file> <reason>` names: AutoFirma cannot judge it (SHA-3, chunked BER content, a tampered countersignature: it verifies the signers only).

It also verifies the XAdES signatures of `tests/xades`, every signature of each file, but the detached ones: it takes no detached content for XAdES.

`autofirma/Generate.java` makes the CAdES fixtures in `tests/autofirma`, `autofirma/GenerateXades.java` its XAdES ones and `autofirma/GeneratePdf.java` its PDFs. In `tests/pades` it verifies every PDF the manifest lets it judge, rades' own and rades' over AutoFirma's; a file it cannot read is listed with `#autofirma-skip` and the reason, and an exception of its own counts as a disagreement.

## Encrypted PDFs

`pdfbox/Encrypt.java` judges nothing: it makes the inputs of `tests/encrypted` with PDFBox and OpenPDF, so that rades does not judge its own encryption.

`ComparePades.java` signs with DSS every encrypted PDF of the manifest of `tests/pades`, but the tampered ones and those that leave strings in clear (`-clear-strings`, `-attachments`): PDFBox, under DSS, encrypts strings there although `/StrF` is `Identity`. PDFBox also reads RC4 of revision 4 with keys of 128 bits only, so `v4-rc4-64` has no golden vector. `/Extensions` differs because the header of these files says 1.4 and their catalog 1.7.

AutoFirma's validator takes no password, so `AutoFirma.java` checks an encrypted PDF with AutoFirma's own PDF reader and signature classes, as the validator does: of a document time stamp, only the validity dates of the certificate. The manifest names the encryptions that this reader cannot open.

## Human run

What no oracle judges, such as the look of a stamp, is for a person. `just human-run <directory>` (`pdfbox/HumanRun.java`) leaves there:

* `vectors`: one golden vector of each kind, for the conformance checker below and for Adobe's reader. `index.tsv` has the kind of each one and the password of the encrypted ones, which is the owner's. The encrypted vectors are the `open-` ones, whose user password is empty: the conformance checker takes no password, and it opens encrypted PDFs only when the user password is empty.
* `images`: the pages of every golden vector with a stamp, drawn by PDFBox with whatever font the system has for Courier. Look at the wrapping, the size, the accents, the rotation and the proportions of the rubric.

## ETSI Signatures Conformance Checker

A manual step, run by hand when a format closes: the procedure and every run are in [`etsi-checker.md`](etsi-checker.md).

In `ComparePades.java`, an existing field is signed by its full name (`existing`). DSS makes the field invisible, with a zero rectangle and an empty appearance, and does the same to its widget; rades signs the field of the form's author as it was. Both are in `EXPECTED` (`field /Rect`, `field /Kids`).

The `bb-stamp-<rotate>` cases give DSS the same text and box, measured from the upper left corner of the page once turned. Only the appearance may differ (`field /AP`): DSS embeds a font and draws its own way. DSS puts a stamp on one page only, so for `tests/pades-copies` it signs without the stamp copies, and the signature and its field are what is compared.

A case named `bt-*` is signed by DSS at B-T, with the token of `tests/tsa/bt-pades-*.tsr` that rades added, so the `signature-time-stamp` has to be the same. DSS only adds one, and only while signing: the second token of `bt-*-twice` and the tokens on finished signatures of other programs (`bt-autofirma`, `bt-adbe`) have nothing to compare with, and `Dss.java` validates them.
