# Oracles

Java programs, run with JBang outside the crate, that judge rades' signatures with other implementations. `just oracles` runs them all; the `oracles` CI job runs it on Linux on every PR.

The seam is a directory of signatures with a `manifest.tsv` (and any `manifest-*.tsv` beside it, read as one): one line per signature, `file indication level [content]`, the verdict as DSS's simple report names it (`TOTAL_PASSED CAdES-BASELINE-B`) and, for a detached signature, the file it signs, relative to the manifest (`digest:SHA-256:<file>` makes DSS validate through a `DigestDocument` of that file's digest; AutoFirma reads the file). A line `#dss-signatures <file> <passed> <failed>` says how many signatures DSS finds in the file, countersignatures included, and how many of them pass and fail; without it there must be exactly one. When its signatures have different levels, the level column lists one for each (`CAdES-BASELINE-B,CAdES-BASELINE-T`) and that line is left out; if their indications differ too, the indication column lists one for each, in the same order (`TOTAL_FAILED,TOTAL_PASSED` over `PDF-NOT-ETSI,PAdES-BASELINE-B`), and AutoFirma has no verdict for the file. A line `#dss-commitment <file> <oid>[,<oid>]` makes DSS also report those commitment types for the file. A line `#dss-content-time-stamp <file> intact|broken` says whether DSS finds the imprint of the file's content time stamp to be that of the content; a file without one is neither. A line `#password <file> <password>` gives the password that opens an encrypted PDF: `Dss.java` and `AutoFirma.java` open the file with it, and `ComparePades.java` also has DSS sign with it. Those in `tests/pades` are the owner's, since DSS needs the permission to sign. Each oracle checks every entry of every directory in one JVM run and fails naming each signature whose verdict differs. A new directory is one more argument in the `oracles` recipe.

## DSS

`dss/Dss.java` validates with DSS 6.5.1, offline: it trusts only `tests/pki/root.crt`, with no LOTL, AIA, OCSP or CRL, and is handed `tests/pki/intermediate.crt` to build the chain of signatures that embed only the signer certificate. `dss/policy.xml` is DSS's default policy with missing revocation data lowered from FAIL to WARN, so B-B and B-T pass until M14 brings OCSP and CRL. DSS names the level from the attributes alone, so `Dss.java` reports as B-B a CAdES or PAdES B-T with a signature time stamp DSS does not pass.

In `tests/pades` each entry is a whole PDF, with no content column.

`dss/policy.xml` only warns when a later revision breaks a certification (`DocMDP`) or a lock (`FieldMDP`, `SigFieldLock`), so the verdict stays `TOTAL_PASSED`. `Dss.java` reads those warnings, and the others of `PDF_WARNINGS`, for every signature, and fails on any the manifest does not expect and on any expected one that is missing. To expect some, add a line `#dss-warnings <file> <warning>[,<warning>] <field>`, with the constraint names of the policy and the full name of the signature's field: one line for each signature that has any. `tests/pades/field-after-lock.pdf` triggers the three. DSS does not see every breach: a new value in a locked field breaks a `/P` that forbids it but not the lock on the field, and signing a locked empty field warns of nothing, so the tests of rades check those.

`dss/Compare.java` signs the cases of `tests/dss_cades_bb.rs` with DSS, with the same key, time and options, and compares every field with rades' signature in `tests/dss`. It leaves out only the signature value. For the cases of `tests/dss_cades_bt.rs`, DSS instead adds the tokens of `tests/tsa` to the signature rades started from. A difference fails unless `EXPECTED` gives its reason.

The comparison decodes both CMS structures and lists their fields: version, digest algorithms, encapsulated content, certificates, and per signer the identifier, algorithms and every signed and unsigned attribute, with the fields of each countersignature listed as those of a signer. A field present on one side only counts as a difference. `EXPECTED` in `Compare.java` is the list of accepted differences, each with its reason. To add a case, add its test in `tests/dss_cades_bb.rs`, its line in `tests/dss/manifest.tsv` and its `Case` in `Compare.java`; `RADES_BLESS=1` writes the golden vector.

`dss/ComparePades.java` does the same with the PDFs of `tests/pades`. The last revision of each one is rades' signature; DSS signs what comes before it and the program compares every entry of the signature dictionary and of the field, the `/Fields` and `/SigFlags` of the form, the `/Extensions` and `/Perms` of the catalog, and every field of the CMS but the signature value. What has to differ is checked against its own PDF instead: the `/ByteRange` leaves out only `/Contents`, and the `message-digest` is that of the bytes it covers. Each entry of `EXPECTED`, in `PadesDifferences.java`, has what DSS and rades write, as regular expressions, and the reason; anything else in that field still fails. To add a case, add the golden vector, its line in `tests/pades/manifest.tsv` and its `Case` in `ComparePades.java`, with the options DSS needs to sign the same.

`dss/CompareXades.java` does the same with the XAdES signatures of `tests/xades`: DSS signs each case of `tests/dss_xades_bb.rs` with the same key, algorithm, time, content, MIME type, canonicalizations and, for an enveloped signature, the same transforms, and both signatures are compared element by element (`XadesFields.java`). Each field is an element's path within the signature, its attributes and its text, plus the XML declaration and where the signature stands. `Id` values count as `*`, a same-document URI as the path of what it points to, and a digest over part of the signature as a node-set is left out, since it covers `Id` values; the signature value is left out too. A digest whose last transform is base64 is that of the content alone, so it is compared. `EXPECTED` in `CompareXades.java` lists the accepted differences, each a regular expression over `<case>: <field>` with its reason: the XML declaration (DSS serializes again with `standalone="no"`, rades keeps the input's bytes, ADR-0004), `IssuerSerialV2` (EN 319 132-1 says it should not be present), the order of the references with a signed `KeyInfo` (#239), and `CommitmentTypeId/Description` (rades writes the URI only), and the `DataObjectFormat` of the references inside a manifest (DSS writes none; it signs a manifest given as an XML document, enveloping). Any other difference fails. To add a case, add its test in `tests/dss_xades_bb.rs`, its line in `tests/xades/manifest.tsv` and its `Case` in `CompareXades.java`; `RADES_BLESS=1` writes the golden vector. A co-signature case gives DSS rades' first signature to co-sign, and both signatures are compared; DSS refuses to co-sign a signature with an `enveloped-signature` transform, as AutoFirma's are, even when an XPath leaves out every signature after it. A co-signature of a detached signature is compared with what DSS signs over the same content, alone (`XadesFields.ofLast`), and where it stands is an accepted difference: rades puts it in the root that holds both signatures. DSS cannot wrap an enveloping signature and its co-signature in a new root, so those are not compared. A countersignature case (`XadesCountersigns.java`) gives DSS the same input to countersign its last signature in document order; DSS countersigns enveloped only. Its own `EXPECTED` records DSS's bug: with an inclusive canonicalization and namespaces other than `ds` in scope of the countersigned `SignatureValue`, DSS digests it wrongly and its own countersignature fails its own validation; and AutoFirma's redundant `ds` declarations, which DSS drops when it serializes the document again.

DSS does not take a UTF-16 document as XML: `CompareXades.java` gives it the same document in UTF-8, which has the same canonical form, and `Dss.java` validates every `.xml` file as XML whatever its first bytes.

`dss/GenerateXades.java` makes the XAdES signatures of `tests/xades-foreign`, which rades reads; it is run by hand and is not part of `just oracles`.

`dss/Corpus.java` judges what `just dss-pdfs <DSS checkout> <directory>` writes: rades' B-B signature over each PDF of the checkout's `dss-pades/src/test/resources`, and a document time stamp over that. It prints the totals, and every earlier signature whose verdict, level or warnings changed. The encrypted ones are opened with the passwords of DSS's own tests; one whose permissions allow only the fields it has is signed in an empty one, with no document time stamp. DSS's PDFs are never committed, so it is not part of `just oracles`. A level that rises, and the time stamp itself, do not count as changes.

## veraPDF

`verapdf/VeraPdf.java` runs veraPDF 1.28.2 over `tests/pdfa`: PDF/A files made by `tests/pdfa.rs`, one for each part of the standard, before and after an invisible signature. A manifest line says `file flavour PASS` or `file flavour FAIL <rule>[,<rule>]`, so both a regression and a fix of conformance are seen.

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

A manual step, since the checker is web upload only, with no API: closing a format includes running its signatures through it. It checks structure and the signature value against the standard, not the chain or validity dates, so DSS stays the validity oracle.

1. Log in at <https://signatures-conformance-checker.etsi.org/pub/index.php> (free registration).
2. For PAdES, take the signatures from the `vectors` of `just human-run`. Pick the format's checker and its baseline profile: for CAdES, ETSI EN 319 122-1 v1.1.1.
3. Upload the signature. The CAdES checker takes only `.p7m` files. Upload only signatures made with `tests/pki`.
4. Download the report zip. `CAdES-signature-1/docs/errorsandwarnings.html` lists errors and warnings; `fullreport.html` states whether the validation succeeded.

A signature passes with no errors.

For XAdES, upload `tests/xades/manifest-two.xml`, made with `tests/pki`, to confirm that the checker reads the `DataObjectFormat` of a `ds:Manifest` and of each reference inside it as rades writes them.

PAdES uses ETSI EN 319 142-1 v1.1.1, one profile for B-B and B-T. A run over 18 vectors of `just human-run` (text, rubric, both, a turned page, several pages, an existing field, certification with a stamp, and a document time stamp after a visible signature) found no errors and no warnings. It finds no signature in the encrypted vectors, and says nothing about why: it has no field for the user password. The same nine encrypted cases, signed over inputs with an empty user password (the RC4 and AES ciphers, and B-T by both routes on AES-128), gave one signature each, with no errors and no warnings. Adobe's reader draws a several-page stamp, a turned page and an encrypted file as expected, and reports the document as not modified. A run over one golden vector of `tests/pades` of each kind (the algorithms, the optional attributes, several signatures, an existing field, certification, a lock, and B-T by both routes) found no errors and no warnings. The checker crashes with a `NullPointerException` on `bb-content.pdf` when it computes the imprint of the content time stamp, a fault of the tool: DSS checks that imprint.

 The CAdES checker warns on the `smimeCapabilities` attribute (OID 1.2.840.113549.1.9.15) that `openssl cms` adds: it does not know it and skips it.

In `ComparePades.java`, an existing field is signed by its full name (`existing`). DSS makes the field invisible, with a zero rectangle and an empty appearance, and does the same to its widget; rades signs the field of the form's author as it was. Both are in `EXPECTED` (`field /Rect`, `field /Kids`).

The `bb-stamp-<rotate>` cases give DSS the same text and box, measured from the upper left corner of the page once turned. Only the appearance may differ (`field /AP`): DSS embeds a font and draws its own way. DSS puts a stamp on one page only, so for `tests/pades-copies` it signs without the stamp copies, and the signature and its field are what is compared.

A case named `bt-*` is signed by DSS at B-T, with the token of `tests/tsa/bt-pades-*.tsr` that rades added, so the `signature-time-stamp` has to be the same. DSS only adds one, and only while signing: the second token of `bt-*-twice` and the tokens on finished signatures of other programs (`bt-autofirma`, `bt-adbe`) have nothing to compare with, and `Dss.java` validates them.
