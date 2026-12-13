# What to check in a PDF before adding a signature

Research for [#128](https://github.com/sgomez/rades/issues/128), read on 2026-12-13. Sources are listed [at the end](#sources); **UNVERIFIED** marks what was not read in its source. "Error", "fact" and "nothing" mean: rades refuses to sign, rades tells the caller, rades does neither.

## Answer

rades refuses only when the PDF itself, read without judging any signature, says the new signature is forbidden or would break an earlier one. It reports what the caller needs to decide the rest. It does not look for shadow attacks: before signing they need page layout, after signing they need rendering or the rules of M13.

Writing only incremental updates is worth more than any check: it keeps the bytes of every earlier signature (ISO 32000-1 §7.5.6, §12.8.1 NOTE 1), so most of AutoFirma's "unregistered signatures" problem disappears.

## Checks

No check in this table needs rendering, and none verifies a signature. "Signature" excludes document time stamps unless said.

| # | Check | Harm prevented | Source | Result |
| --- | --- | --- | --- | --- |
| 1 | Encrypted, and no password opens it or the handler is unsupported | An update whose strings and streams are not encrypted like the rest | EN 319 142-1 §5.5; ISO §7.6 | **Error** |
| 2 | Encrypted, opened with user access, and `/P` forbids the operation: a new field needs bits 4 and 6; filling an existing one needs bit 6 or 9. Also for document time stamps | Ignoring the access its author granted | ISO §7.6.3.2, Table 22 | **Error** |
| 3 | Certified with DocMDP `/P` 1 | The new signature invalidates the certification | ISO §12.8.2.2, Table 254; §12.8.4, Table 258 | **Error**, except for a document time stamp |
| 4 | Certified with `/P` 2 (also the default) or 3 | None: signing is permitted | ISO Table 254; EN 319 142-1 §5.4.2.3 NOTE | **Fact**: the level |
| 5 | The target field is locked by the FieldMDP, or by the `/Lock`, of a field already signed | The new signature changes a locked field and invalidates the earlier one | ISO §12.8.2.4, Table 256; §12.7.4.5, Table 233 | **Error**, except for a document time stamp |
| 6 | Certifying a PDF that already has a signature or a document time stamp | A second certification, or one that is not the first signed field | ISO §12.8.1, §12.8.2.2.1 | **Error** |
| 7 | The named field does not exist, is not `/Sig` or already has `/V` | Overwriting an earlier signature, or signing somewhere else | ISO §12.7.4.5 | **Error** |
| 8 | A name asked for a new field is already in use | Two fields with one name must share their value | ISO §12.7.3.2 | **Error** |
| 9 | The field's seed values (`/SV`) have a required constraint that the request breaks or rades cannot evaluate | "Signing shall not take place" | ISO §12.7.4.5, Tables 234 and 235 | **Error** naming the constraint |
| 10 | The field's seed values have optional constraints | None: they are recommendations | ISO Table 234, `Ff` | Nothing |
| 11 | The box of a visible signature is outside its page | A signature nobody sees, or only in part | Behaviour of DSS and AutoFirma; no clause found | **Error** |
| 12 | The box of a visible signature overlaps an annotation | Covering a form value or another signature, as in the sneaky signature attack | DSS; [Certification] §V-B, §VIII-B | **Fact**, with visible signatures (#130) |
| 13 | Each signature field, signed or empty: name, kind, `/SubFilter`, raw when unknown | The caller not knowing what is already there | ISO §12.8.1, Table 252 | **Fact** |
| 14 | What the `/ByteRange` of each signature covers: shape, end, and whether bytes follow the last one | Signing on top of changes that earlier signers did not see | ISO §12.8.1; EN 319 142-1 Table 1 (k) | **Fact** |
| 15 | The form has `/XFA` | An XFA viewer may show something other than the pages (UNVERIFIED how viewers treat a field added outside the template) | ISO §12.7.8 | **Fact** |
| 16 | Usage rights (`/Perms` `/UR3`) | The reader may stop granting the extra features; no signature of a person is affected | ISO §12.8.2.3 | Nothing: keep it as it is |

Not a check, but a duty that comes with row 7: when the field has a `/Lock`, its `/Action` and `/Fields` are copied into a FieldMDP transform of the new signature (ISO §12.8.2.4).

### Checks left out

| Check | Harm | Needs | Why not |
| --- | --- | --- | --- |
| Shadow attack, *hide*, before signing: an image or field over other content | The attacker uncovers it after the signature | Layout of text, images and forms, which is most of a renderer | Slight overlaps are normal, so the paper's own detector uses a percentage ([Shadow] §VIII-A). Caller |
| Shadow attack, *replace*, before signing: fonts, overlays of fields | Values change after the signature | — | Impossible: the preparation "is indistinguishable from a benign injection" ([Shadow] §VIII-A) |
| Shadow attack, *hide-and-replace*, before signing: unreferenced page trees, duplicate objects | Another document appears after the signature | Scanning objects outside the cross-reference table; no rendering | Any incrementally edited PDF keeps old copies of its objects (ISO §7.5.6), so a bare fact would fire on honest files. Nothing for now |
| The page looks different since the last signature | Signing a manipulated document | Rendering both revisions | Caller, with the offsets of row 14 |
| Form values changed since an earlier signature | Same | Field comparison, plus DocMDP and FieldMDP to judge it: validation | M13. Filling fields between signatures is the normal workflow of EN 319 142-2 A.4 |
| Earlier signatures are cryptographically valid | Building on a broken document | Validation | M13 |
| JavaScript and other active content | Changing appearance; code run on signed PDFs in Adobe products ([Shadow] §IX, [Certification] §IX) | Walking every object; no rendering | Caller. Certifying *should* add a `/Legal` dictionary with these counts (ISO §12.8.5): decide it with certification |

## Details that change the implementation

- **Look for the certification in two places.** The signature dictionary "may also" be referenced from `/Perms` (ISO §12.8.1), and without that reference a forbidden change still invalidates it (§12.8.2.2.1). DSS, with PDFBox, reads only `/Perms` before signing. rades should also read `/Reference` of each signature.
- **Document time stamps go through.** DocMDP is to be ignored for them (EN 319 142-1 §5.4.3) and for DSS updates (§5.4.2.3). Without this, a certification with `/P` 1 could not reach B-T by document time stamp. For FieldMDP and `/Lock` the EN is silent; the exception in row 5 follows DSS.
- **A new field under `/P` 2 or 3 is accepted.** ISO permits "signing" without saying whether the field may be new. The EN note allows "additional signatures" and DSS signs; the attack paper confirms that the specification does not forbid it, and proposes that it should ([Certification] §V-B, §VIII-A). What Adobe's viewers say of it is UNVERIFIED.
- **FieldMDP and new fields.** ISO locks "form fields" and does not say whether `All`, or `Exclude` without our name, reaches a field that did not exist. DSS refuses both. So should rades: the cost of being wrong is someone else's signature.
- **`/P` inside `/Lock`** is not in ISO 32000-1 Table 233. DSS reads it and treats 1 as "no changes". It is believed to come from Adobe's extensions and PDF 2.0 (UNVERIFIED).
- **A DocMDP `/P` outside 1 to 3** is invalid (Table 254). DSS takes it as 2 before signing; rades should refuse, since it cannot tell what was meant.
- **Seed values that clash with PAdES.** A required `/SubFilter` without `ETSI.CAdES.detached` can never be met. A required `/Reasons` clashes with a signature policy or commitment type (EN 319 142-1 Table 1 (m)). A required `/AddRevInfo` asks for revocation data inside the signature value, which rades does not have at B-B or B-T. `/TimeStamp` carries its own `/Ff`, and 1 demands a time stamp.
- **DSS passing is not proof.** Its default policy has `DocMDP`, `FieldMDP` and `SigFieldLock` at `WARN`, so a broken certification can still be `TOTAL_PASSED`. The tests of rows 3 to 5 must look at those warnings.

## What the others do

| Case | DSS 6.5.1 | AutoFirma (`bd9254b`) | rFirma (`35ac92d`) |
| --- | --- | --- | --- |
| Certified | Error on `/P` 1, configurable; skipped for document time stamps | Asks on `/P` 1; `allowSigningCertifiedPdfs` answers for the user | Refuses **any** `/DocMDP` found in the bytes, whatever its `/P`; a site's request may ask or allow it |
| FieldMDP, `/Lock` | Error, same configuration. `/Lock` only when it has `/P` | No check found | No check found |
| Certifying a signed PDF | Leaves the certification out in silence | No check found | Bridge |
| Encrypted | Error without a password, and by permission bits with user access | Needs the owner password, whatever the bits | Refuses before the PIN, unless a password is given |
| Seed values | No support found | No support found | No support found |
| Unregistered signatures | No check | Asks if a `/Type /Sig` dictionary has no `/SubFilter` or one outside its list of four | The same list, searched in the bytes; asks within the consent |
| Form changed after signing | Validation only | Asks, only if the site sent `checkSignatures`, or when validating | Through the bridge, only for `checkSignatures` |
| Visual change after signing | Validation only: page count, annotation overlap, rendered comparison | Same condition. Renders up to 10 pages at 40 dpi; **any exception counts as "no suspicion"** | Same condition, same code |
| Box outside the page | Error, configurable | Error if outside every page chosen; otherwise trims it to fit the first one | Not reviewed (#126) |
| Box over an annotation | Error, configurable | No check when signing | Not reviewed (#126) |
| Usage rights | Logged and left | Removed | Bridge |

Three conclusions:

- **"Unregistered signatures" protects from AutoFirma itself.** Its documentation speaks of signatures outside the form fields, but the code looks at the `/SubFilter`. The danger is real there because AutoFirma rewrites the whole file when it finds no signature field, no password and no `alwaysCreateRevision`. rades never rewrites, so it needs neither the error nor the question.
- **Both references leave shadow attacks to validation.** Neither looks for them in an unsigned PDF, and DSS's documentation says no known algorithm detects them with certainty.
- **rFirma would accept more than today.** PDFs certified with `/P` 2 or 3, which it refuses, become signable, as in AutoFirma. Its questions for `checkSignatures` still need the bridge, or a renderer, until M13.

## Recommendation

1. **Errors**: rows 1 to 3, 5 to 9 and 11, one typed variant each, raised in phase 1, before any data to sign comes out. No option turns them off.
2. **Facts**: rows 4 and 12 to 15, on the type that reads a PDF, available without signing. They are data, not warnings: rades never says "suspicious".
3. **Always an incremental update**, also for the first signature, and no repair by rewriting.
4. **Shadow attacks, form changes and visual changes are out** of this spec, named as exclusions. The documentation of signing says that rades does not check what the signer sees.
5. Rows 1, 2, 6, 9, 11 and 12 follow the scope of encryption (#127), certification, existing fields and visible signatures (#130). If one is left out, what remains is the refusal: an encrypted PDF or a field with required seed values is an error, never ignored.

### Alternatives rejected

- **Reporting everything and refusing nothing.** A caller that forgets to look breaks someone else's signature, and Table 258 says that applications *shall* enforce DocMDP.
- **Refusing any certified PDF**, as rFirma does. `/P` 2 and 3 exist so that others can sign.
- **Configurable alerts**, as DSS has. Every check becomes optional, for callers that have not asked for it.
- **Asking through an exception and a flag**, as AutoFirma does. A dialogue belongs to the application.
- **An error when there are bytes after the last signature.** It would refuse legitimate DSS updates, time stamps and filled forms.
- **Porting the structural approximation of shadow checks that rFirma's bridge uses to list signatures.** It compares page streams and annotation boxes, so it is a partial verdict on a signature: M13.
- **Rewriting unsigned PDFs to drop hidden objects.** It would remove one of the three shadow attacks, but changes the user's file and breaks any signature rades did not recognise.

### For the maintainer

1. **Should `/P` 1 have an explicit way out?** AutoFirma's sites can send `allowSigningCertifiedPdfs=true`, and rFirma honours it today, knowing the result invalidates the certification. Recommended: no. rFirma loses that case; an option can be added later without breaking the API.
2. **Should `/P` 1 inside a `/Lock` count**, although it is not in ISO 32000-1? Recommended: yes, as an error, like DSS.

## Sources

- [ISO]: PDF 32000-1:2008, Adobe's free copy of ISO 32000-1: §7.5.5, §7.5.6, §7.6.3.2, §12.7.2 to §12.7.4.5, §12.7.8, §12.8.
- [EN 319 142-1 V1.2.1]: §4.1, §5.4, §5.5, §6.3. [EN 319 142-2 V1.2.1]: annex A.
- [Shadow]: Mainka, Mladenov and Rohlmann, *Shadow Attacks: Hiding and Replacing Content in Signed PDFs*, NDSS 2021.
- [Certification]: Rohlmann, Mladenov, Mainka and Schwenk, *Breaking the Specification: PDF Certification*, 2021, from the authors' site.
- DSS 6.5.1: `PdfPermissionsChecker`, `PdfSignatureFieldPositionChecker`, `AbstractPDFSignatureService`, `PdfBoxDocumentReader`, `PdfBoxSignatureService`, the lock checks of `dss-validation`, the default `constraint.xml`, and the cookbook. Its OpenPDF implementation was not compared.
- AutoFirma: `PdfUtil`, `PdfSessionManager`, `PdfExtraParams`, `ValidatePdfSignature`, `DataAnalizerUtil`, `ProtocolInvocationLauncherSign`. The owner password rule and the reading of `/Perms` come from the bytecode of `afirma-lib-itext` 1.6; this AutoFirma uses 1.7, which was not at hand (UNVERIFIED).
- rFirma: `admissibility.rs`, `desk.rs`, `confirmation.rs`, `LastSignedRevision.java`, `ValidationBridge.java`, `PreviousSignaturesBridge.java`. "Bridge" means that AutoFirma's code decides.

"No check found" means that a search of the PDF modules gave nothing. ISO 32000-2 was not read, and no viewer was tested.

[ISO]: https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/PDF32000_2008.pdf
[EN 319 142-1 V1.2.1]: https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.02.01_60/en_31914201v010201p.pdf
[EN 319 142-2 V1.2.1]: https://www.etsi.org/deliver/etsi_en/319100_319199/31914202/01.02.01_60/en_31914202v010201p.pdf
[Shadow]: https://www.ndss-symposium.org/wp-content/uploads/ndss2021_1B-4_24117_paper.pdf
[Certification]: https://pdf-insecurity.org/download/pdf-certification/paper.pdf
