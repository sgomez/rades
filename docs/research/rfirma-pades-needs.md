# What rFirma needs from PAdES to drop the Java bridge

Answers [#126](https://github.com/sgomez/rades/issues/126). Read from source on 2026-12-13; nothing was run.

- **rFirma** at commit `35ac92da`. `R/` is `rfirma-app/src-tauri/src/`, `B/` is `rfirma-native-bridge/src/main/java/es/gob/afirma/nativebridge/`.
- **AutoFirma** at tag `v1.9.2`, the version rFirma pins (`rfirma-native-bridge/pom.xml:21`). `AF/` is `afirma-crypto-pdf/src/main/java/es/gob/afirma/signers/pades/`.

## Short answer

- For **signing**, rFirma needs B-B with `ETSI.CAdES.detached`, visible signatures and encrypted PDFs. It does not need B-T: no PAdES it produces today carries a time stamp.
- Nobody creates `adbe.pkcs7.detached` through rFirma. It only has to be read.
- For **reading**, rFirma shows a validity verdict per signature. Deciding validity is M13, so this work alone removes the bridge from PAdES signing, not from the signature panel.

## Paths to the bridge

| Path | What crosses | Source |
| --- | --- | --- |
| Main window | A closed set: subfilter, box and pages, text, rubric, font size 0, consent for unregistered signatures. Always SHA-256 with RSA | `R/signing/domain/config.rs:30-74`, `R/signing/application/cycle.rs:27` |
| Stamp preview | The same, through both phases, with an invented signature value and no PIN | `R/signing/application/preview.rs:14-46`, `R/signing/domain/bridge.rs:309-325` |
| Site protocol and local batch | Every key the site declares, except the few rFirma interprets itself | `R/site/domain/protocol/operation/properties.rs:40-45`, `R/site/application/local_batch.rs:104-115` |
| Command line | The keys of `-config`, through the same function as the site's | `R/desktop/application/command_line/config.rs:10-27`, `R/desktop/adapters/terminal.rs:273-296` |

rFirma's own keys replace the site's (`R/signing/domain/properties.rs:47-55`). There is no whitelist on either side, so **reaching the bridge is not evidence of use**. The evidence column below is what rFirma offers, handles on purpose or tests. Its collection of real site cases has no PAdES (`docs/casos-de-sedes-reales.md`).

`PAdEStri` and the remote batch are signed by the site's server, not by the bridge (`R/site/domain/triphase_server.rs:30-47`).

## Needed for the switch

| Option | Path | Evidence |
| --- | --- | --- |
| `ETSI.CAdES.detached` | All | Always sent, and it overwrites the site's value (`R/signing/domain/config.rs:12`, `142`) |
| RSA and ECDSA, SHA-256/384/512 | Window: SHA-256 with RSA. Site and command line: all | `rfirma-conformance/catalogue/matrix.toml:348-360` |
| Signing a PDF that already has signatures | All | PAdES co-signing is signing again (`PAdESTriPhasePreProcessor.java:233-261`) |
| Visible signature, one or several pages | All | Next section |
| `/M`, `/Name`; `/Reason`, `/Location`, `/ContactInfo` if given | `/M`, `/Name`: all. The rest: site and command line | `AF/PdfSessionManager.java:557-578` |
| Signature policy | Site, command line | `expPolicy=FirmaAGE` is expanded and tested (`rfirma-conformance/catalogue/firma.toml:1382`) |
| Claimed roles, commitment types | Site, command line | Pass-through only, but the CAdES `Options` already has both |
| Encrypted PDF, with its password | Site (asked to the person, or declared), command line | `R/site/application/errand/pdf_password.rs:21-63`. The window refuses them (`R/signing/domain/admissibility.rs:195-197`) |
| Detecting a certified PDF, and signing it on request | Site, command line | Refused unless the site or the person allows it (`R/signing/domain/admissibility.rs:198-200`); the window always refuses |
| Detecting signatures of an unknown `/SubFilter` | All | Needs consent (`R/signing/domain/admissibility.rs:267-280`) |
| Completing with a dummy signature value | Window | The preview. CAdES `complete` checks only the shape of the value (`src/cades.rs`), so the same contract serves with a value as long as the key needs |

Detection has to come from rades's parser: rFirma looks for `/Encrypt`, `/DocMDP` and `/SubFilter` in the raw bytes (`R/signing/domain/admissibility.rs:190-205`), which misses what is inside an object stream.

AutoFirma leaves `signing-time` and the signer location out of the CMS and puts them in the signature dictionary (`AF/PAdESTriPhaseSigner.java:194-202`).

## Visible signatures

The appearance is built in phase 1, inside the signed bytes, so rades cannot leave it to a later step.

### Who computes what

| Step | Today | With rades |
| --- | --- | --- |
| Text of the window: full sentence, rubric only or own phrase | rFirma: five languages, ID numbers masked, date formatted (`R/signing/domain/layer2_text.rs:118-180`) | rFirma |
| Text of a site: `$$SUBJECTCN$$`, `$$SIGNDATE=…$$` and the like, masking, and a default text if there is neither text nor rubric | AutoFirma (`AF/PdfVisibleAreasUtils.java:244-354`, `AF/PdfSessionManager.java:229-243`, `609-621`) | rFirma. rades takes final text |
| Rubric: opaque JPEG with no ICC profile | rFirma (`R/signing/domain/config.rs:127`) | rFirma. rades takes a JPEG |
| Box from the viewer to page space | rFirma (`R/signing/domain/placement.rs:185-220`) | rFirma |
| Undoing iText's rotation of the box | rFirma, with rounded integers (`R/signing/domain/placement.rs:223-232`) | Nobody, for the window: rades takes `/Rect` in user space |
| Pages of the window: all, or a list | rFirma (`R/signing/domain/placement.rs:336-396`) | rFirma |
| Pages of a site: `N`, `-N`, ranges, `all` | AutoFirma (`AF/PdfUtil.java:696-741`) | rFirma. rades takes page numbers |
| Font, line breaks, font size, drawing, upright on a rotated page | AutoFirma and iText | **rades** |

A site's box is in AutoFirma's coordinates, those of the page as displayed. rFirma must convert it, and for that it needs the page count and each page's boxes and `/Rotate`, which its backend does not read today. **rades must expose them.**

### What is drawn

- **Text**: non-embedded Courier, black, left aligned (`AF/PdfVisibleAreasUtils.java:98-121`, `214-228`). The window always sends size 0: the largest size at which the wrapped text fits the box, less a small margin (iText does it; `AF/PdfVisibleAreasUtils.java:535-610` is AutoFirma's copy, for rotated stamps). Without a size, 12 pt (`:47`). rades needs the metrics of one standard font, wrapping, explicit line breaks, size fitting and an encoding with the accents of Spain's languages.
- **Rubric**: behind the text, with its proportions kept (`AF/PdfSessionManager.java:499-508`). With a rubric and no text, only the rubric.
- **Rotation**: the text reads upright on a page with `/Rotate`. Turning the stamp by a given angle (`signatureRotation`) is another feature, and no window offers it.
- **Several pages**: one field with one widget, listed in the `/Annots` of every page and repeated in `/AcroForm/Fields`, with `/P` on the first page (`docs/research/recuadro-replicado-pdfsig.md` in rFirma). rFirma's note measured it: pdfsig and VALIDe count one valid signature, and poppler draws it on every page. The note also says that it departs from ISO 32000-1, citing it from memory; not checked here.
- **Box out of the page**: AutoFirma clips it to the first page and silently drops the pages it does not touch (`AF/PdfUtil.java:607-633`). rades should return an error.

In a site, `visibleSignature=want` or `optional` makes the person draw the box (`R/site/domain/protocol/visible.rs:50-88`), and if the site sends neither text nor rubric, AutoFirma stamps its default text. rFirma has to write that text after the switch.

## Useful later

| Option | Why not now |
| --- | --- |
| **B-T** | `tsaURL` reaches AutoFirma, which looks up a constructor that does not exist, logs a warning and returns the signature without a stamp (`AF/PdfTimestamper.java:314-339`, `396-403`). rFirma knows and keeps it (`docs/adr/0030-una-firma-que-no-se-puede-sellar-no-sale.md`, rule 4). B-T would close that gap; the switch does not depend on it |
| Signing an existing empty field (`signatureField`) | Pass-through only: the window does not offer it, and no test uses it. rades must refuse a field already signed, which AutoFirma replaces without a warning (`docs/research/campos-de-firma-vacios.md` in rFirma) |
| Creating a certification (`certificationLevel`) | Pass-through only, with no known use |
| Font family, style and colour; `signatureRotation` | Pass-through only |
| Embedded font for PDF/A | AutoFirma embeds it (`AF/PdfVisibleAreasUtils.java:158-181`). Without it, a visible signature breaks the file's PDF/A conformance: a regression to accept or to close |
| Validity verdict | See the next section |

Until each arrives, rFirma should refuse the key instead of ignoring it.

## Not needed

- **Creating `adbe.pkcs7.detached`.** rFirma always sends the other, and 1.9.2 also defaults to the other (`AF/PdfSessionManager.java:550-555`). The inventory (§10.3) repeats the outdated Javadoc of `PdfExtraParams`.
- **`append`**, the box on a new blank page: rFirma refuses it (`R/site/domain/protocol/visible.rs:117-137`).
- **Countersignatures**: PAdES has none, and rFirma refuses them (`R/site/domain/protocol/operation/guards.rs:55-68`).
- **`image*`, `attach*`, `pdfVersion`, `compressPdf`, `layer4Text`, `includeQuestionMark`**: edits of the document or of iText's layers, pass-through only.
- **`alwaysCreateRevision`**: rades always appends a revision. AutoFirma rewrites the file on the first signature (`AF/PdfUtil.java:232-238`).
- **`signReservedSize`** as an option: rades knows the size of what it embeds, except for a time stamp.
- **The session, its seal and the time zone lock** (`B/PadesBridge.java:81-99`): they exist because Java rebuilds the PDF in phase 2. The pending signature (ADR-0002) replaces them.
- **SHA-1**: rFirma allows it behind a preference (`R/desktop/domain/sign_arguments.rs:182-194`). rades has no SHA-1 in `DigestAlgorithm`, so that preference stops working for PAdES.

## Reading existing signatures

| Consumer | Entry of the bridge |
| --- | --- |
| Signature panel, `verify --json` and `verify -v` | `autofirma_previous_signatures` |
| A site with `checkSignatures=true` (`R/site/application/errand/desk/confirmation.rs:22-71`) | `autofirma_validate_signatures` |
| Plain `verify` | `autofirma_verify_signatures` |

Two kinds of data come back (`R/signing/domain/document_signatures.rs:63-100`, `B/PreviousSignaturesBridge.java:536-606`):

- **Facts**: signer and issuer names, serial number, validity dates, algorithm, profile, signing time, time stamp and its TSA, certification, order. rades can give them without judging anything. The subfilters to read are `ETSI.CAdES.detached`, `adbe.pkcs7.detached`, `adbe.pkcs7.sha1` and `ETSI.RFC3161` (`B/PreviousSignaturesBridge.java:112-122`).
- **Verdicts**: valid, expired or invalid with a reason; modified after the last signature, form filled after signing, content laid on top (`B/PreviousSignaturesBridge.java:151-201`). They need the digest, the signature value, the `/ByteRange` coverage and a comparison of revisions. They do not need trust, revocation or network.

The bridge also keeps XAdES, FacturaE, the certificate filters and the expansion of `expPolicy`. This switch removes PAdES signing from it, not the library from rFirma.

## Recommendation

1. **First spec, B-B and B-T**, as the map says. Include the dictionary entries, policy, roles and commitments, the detection of certified and encrypted PDFs, page geometry, and the facts of existing signatures, `adbe.*` included. Order B-B first: rFirma does not wait for B-T.
2. **Second spec, what the switch lacks**: visible signatures and encrypted PDFs. rFirma switches when both specs are done, not after the first.
3. **Visible signature API**: final text, a JPEG, a user-space rectangle and page numbers. One built-in font, with a fixed or fitted size. No AutoFirma keys, placeholders, masking or page grammar.
4. **Later**: empty fields, certification, text styling, `signatureRotation` and embedded fonts.
5. **The signature panel stays on the bridge** until rades checks integrity.

### Alternatives rejected

- **Accept AutoFirma's `extraParams` in rades.** It would carry one consumer's protocol into the library, and most keys have no known use.
- **Let the caller draw the appearance** and pass a finished form XObject. It moves font metrics, wrapping and fitting to every consumer.
- **Match iText's output exactly.** Nothing in rFirma depends on it: the preview is the signed PDF itself, so it follows whatever rades draws.
- **Switch after the first spec, sending visible signatures to the bridge.** Two PAdES engines to maintain, and the box is a central feature of the window.
- **Create `adbe.pkcs7.detached` for compatibility.** There is nobody to be compatible with.
- **Leave B-T out because rFirma does not need it.** It is one of the map's levels, and it fixes a fault that rFirma documents.

## For the maintainer to decide

1. **Reading**: keep the bridge for verdicts until M13, or bring forward an integrity check without trust or revocation.
2. **Several pages**: copy AutoFirma's shared widget, measured but irregular, or use one field with one widget per page, which would need measuring in the same validators. Either way it is a single signature.
3. **PDF/A**: accept for a time that a visible signature breaks the conformance, refuse it, or embed a font from the start.
