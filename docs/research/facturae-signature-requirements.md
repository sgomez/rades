# What FacturaE requires of a signature, and where it clashes with XAdES baseline

Resolves [#240](https://github.com/sgomez/rades/issues/240). Researched 2026-12-16 from the texts listed in [Sources](#sources).

**Policy** is the FacturaE signature policy v3.1, **EN** is EN 319 132-1 V1.3.1, **T2** its Table 2 (§6.3) with the letter of the requirement, **TS** is TS 101 903. *Inference* marks what follows from the text but is not written in it. Nothing was uploaded to any validator. The two sample invoices published on the FacturaE site were read only for the structure of their signatures.

**Answer: one signature can meet both texts.** Everything the policy makes mandatory is allowed by EN, and everything EN forbids is optional in the policy. What the texts do not settle is whether the official validators accept the V2 properties EN demands.

## 1. The policy

### Versions, identifier and hash

| | v3.1 | v3.0 |
| --- | --- | --- |
| Identifier | `http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf` | `http://www.facturae.es/politica de firma formato facturae/politica de firma formato facturae v3_0.pdf`, with spaces |
| SHA-1 | `Ohixl6upD6av8N7pEvDABhEL6hM=` | `HQvPemjDslVpcNmaJPpbHzhdZ50=` |
| SHA-256 | `a/vDoueJq9zxWGCFwdsXdlXtkFSEek4XVtmlQCEDaE8=` | `pg7ipi2EKENlAFimt3gVrAS3lPbz/VbfEqy5j8S1FjY=` |
| Published by the site | Yes, in files next to the PDF | Yes, same |
| In the official sample | Yes (SHA-1) | Yes (SHA-1) |
| Archived original PDF | Matches both hashes | SHA-1 matches; SHA-256 not recomputed |
| PDF served today | **Does not match**: SHA-1 `f/LPQFpMc/ha+1dJ+Y5y11OPVnM=` | **Does not match**: SHA-1 `n2iOk6rgsAbcLAYJIvQqnl0aLcI=` |

- The site replaced the PDFs and kept the hashes. The v3.1 text extracted from the archived and the served files is the same. The hash has to be a constant.
- The example inside **both** PDFs shows `xmfh8D/Ec/hHeE1IB4zPd61zHIY=`. It matches no file found and no published hash.
- **AutoFirma uses that example value for v3.0**, and our inventory (§10.2) copied it as the v3.0 hash. The published one is `HQvP…`.
- v3.1 changes two things: the identifier, and a paragraph that accepts XAdES versions after 1.2.2 "as long as it does not imply significant changes in the syntax of the tags used in this policy", with the version-bearing values set to the version in use. Nothing else in the rules changes.

### The basic profile (§1)

| Subject | Requirement | Policy |
| --- | --- | --- |
| Form | XAdES-EPES; the signature is "one more field" of the invoice, so enveloped | Introduction, §1.3 |
| Reference to the invoice | `URI=""` with the enveloped-signature transform, and no other shown | §1.3 |
| Reference to `SignedProperties` | With `Type`; v1.2.2 in the text, the version in use according to the notes | §1.3 |
| Reference to `KeyInfo` | Mandatory: "this information needs to be signed" | §1.3 |
| `KeyInfo` | At least the signing certificate, in `X509Data/X509Certificate` | §1.3 |
| `SigningTime` | Present | §1.2 |
| `SigningCertificate` | Optional (`?`) | §1.2 |
| `SignaturePolicyIdentifier` | Present, with the identifier and the hash of the policy | §1.3 |
| `SignerRole` | Optional. If used, exactly one claimed role: `supplier` or `emisor`, `customer` or `receptor`, `third party` or `tercero` | §1.3 |
| `UnsignedProperties` | Shown with no content and no `?` | §1.2 |
| Canonicalization, hash and signature algorithms | Those "defined in the XMLDSig standard", undated | §6 |
| Certificates | By reference to RD 1496/2003 art. 18, since repealed; see §3 | §4 |

It says nothing of `DataObjectFormat`, `SignatureProductionPlace`, commitment types, several signatures or countersignatures.

XMLDSig is cited undated. The current one, 1.1, requires RSA and ECDSA with SHA-256, has SHA-384 and SHA-512 as optional, and discourages SHA-1 for signing. So SHA-2 and ECDSA are within the policy (*inference*); RSA-PSS is not in its list.

### The profile with validation data (§2)

XAdES-X-L: `SignatureTimeStamp` (any number), `CompleteCertificateRefs`, `CompleteRevocationRefs`, `SigAndRefsTimeStamp` or `RefsOnlyTimeStamp`, `CertificateValues` and `RevocationValues`. The time stamp should come within three days of `SigningTime` and always before the certificate expires.

There is no profile with a time stamp alone. B-T adds an unsigned property that §1 neither describes nor forbids.

## 2. The versions of FacturaE

| Version | Namespace | `ds:Signature` | Accepted by FACe |
| --- | --- | --- | --- |
| 3.0 | `http://www.facturae.es/Facturae/2007/v3.0/Facturae` | Same in all | No |
| 3.1 | `http://www.facturae.es/Facturae/2007/v3.1/Facturae` | | No |
| 3.2 | `http://www.facturae.es/Facturae/2009/v3.2/Facturae` | | Yes |
| 3.2.1 | `http://www.facturae.es/Facturae/2014/v3.2.1/Facturae` | | Yes |
| 3.2.2 | `http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml` | | Yes; in force since 2018-02-25 |

In all five, `ds:Signature` is the **last child of the root `Facturae`**, `minOccurs="0"` and at most one. It is optional only "to ease the validation and transmission of the file"; the schema says an invoice needs it to be legally valid before third parties.

Consequences (*inference*):

- A second, parallel signature breaks the schema. It would also break the first: the enveloped transform removes only the signature that holds it.
- A countersignature inside `UnsignedProperties` breaks neither. No text asks for one.
- The root has no `Id` attribute, so `URI=""` is the only way to refer to the whole invoice.
- The version of the format and the version of the policy are independent: 3.2, 3.2.1 and 3.2.2 use policy v3.1. Policy v3.0 goes with invoices nobody accepts any more.

## 3. Current Spanish rules that touch the signature

| Rule | What it says |
| --- | --- |
| Ley 25/2013, art. 5 and DA 2 | Invoices to public bodies are signed with an advanced signature on a qualified certificate, or an advanced seal. Until an order says otherwise, FacturaE 3.2 and "XAdES", with no version or level |
| Orden HAP/1074/2014 | The entry point rejects an invoice whose signature does not comply. The certificate must be in the trusted list |
| Orden HAP/492/2014, annex II (from HAP/1650/2015) | The accounting registers check the XSD and "the signature policy in force associated with the Facturae format". **This makes the policy binding** |
| RD 1619/2012, art. 10.1 a) | An advanced signature on a qualified certificate for signature, or a seal on one for seal, guarantees authenticity and integrity |
| RD 238/2026, art. 7 | Between businesses, FacturaE is one of the accepted syntaxes; invoices issued through private platforms need an advanced signature. No policy or XAdES level named. The public solution takes UBL |

RD 238/2026 keeps FacturaE alive outside the public sector. Whether those platforms will demand the policy is UNVERIFIED.

## 4. Against EN §6.3

| Policy | EN | Verdict |
| --- | --- | --- |
| Enveloped, `URI=""`, enveloped transform | Allowed (g) | Both |
| Reference to `SignedProperties`, `Type` with a version | `Type` shall be `http://uri.etsi.org/01903#SignedProperties` (§4.4.2) | Both. v1.2.2 had its own value; the official v3.1 sample already uses the one of EN |
| XAdES namespace 1.2.2 "or later" | 1.3.2 | Both. The official v3.1 sample uses 1.3.2 |
| `KeyInfo` signed | T2 does not ask for it and nothing forbids it; `ds:Reference` is ≥ 2 | Both |
| Certificate in `KeyInfo` | Shall (a); the chain should be there when verifiers lack it (b, c) | Both |
| `SigningTime` | Shall (h) | Both |
| `SignaturePolicyIdentifier` with hash | May, 0 or 1 | Both |
| SHA-1 as the **hash of the policy** | Only MD5 is forbidden (§6.2.1); SHA-1 goes against a "should", through TS 119 312 | Both. The site also publishes SHA-256 |
| `SigningCertificate` (v1), optional | **Shall not**; `SigningCertificateV2` shall | Both, by leaving v1 out. V2 is not in the policy |
| `SignerRole` (v1), optional | **Shall not**; `SignerRoleV2` may | Both, by leaving the role out or using V2. Same `ClaimedRoles` inside |
| No `DataObjectFormat` | Shall, with `MimeType`, for each signed data object but `SignedProperties` (k, l) | Both: the policy does not forbid it |
| Empty `UnsignedProperties` | **Shall not** be empty (§4.3.3) | Both, by leaving it out, as the official samples do |
| C14N from XMLDSig | Six values allowed (d), without comments (e) | Both. The samples use inclusive C14N 1.0 |
| X-L profile | Refs v1 **shall not** at any level; refs V2 shall not from B-LT up | **Clash**, outside B-B and B-T |

Two readings to settle:

- **Is V2 a "significant change in the syntax of the tags"?** If it is, the policy stays with the v1 tags, but only where it uses them, and both are optional. Leaving them out complies even with the strict reading. Adding V2 adds something the policy does not list, like `DataObjectFormat`. The certificate is protected anyway by signing `KeyInfo`, which is the alternative TS 101 903 V1.2.2 §4.4.1 gives to `SigningCertificate`.
- **Does the reference to `KeyInfo` need a `DataObjectFormat`?** To the letter of (k), yes: only `SignedProperties` is exempt, and "data object" is whatever is digested (§3.1). DSS exempts `KeyInfo` when it checks (k), but writes one for it by default when it signs. What the ETSI conformance checker does is UNVERIFIED. Writing one satisfies both.

## 5. What the validators accept

| Source | What it says |
| --- | --- |
| FACe, FAQ for providers (PDF dated 2023-04-26), §2.3 | Accepted: "**XAdES B-Level with a signature policy**, XAdES-EPES and XAdES XL" |
| FACe, integration recommendations (2019-12-12), §3.2.2 | "Any of the formats XMLDsig or XAdES in any of its variants", with the classes of certificate it takes |
| FACe, SOAP manual for providers (2026-09-01) | Errors 428 incorrect signature, 440 incorrect policy, 453 format of signature not accepted, 432, 434, 439 and 442 about the certificate |
| eFACT, the entry point of Catalonia (AOC, 2024) | Frequent errors: policy missing or wrong; **commitment type present**, not found in the policy; `SigningCertificate` missing; `X509IssuerName` badly written |
| Official samples, v3.0 and v3.1 | Three references, inclusive C14N, RSA with SHA-1, `SigningCertificate` v1, role `emisor`, `KeyValue` next to the certificate |
| AutoFirma | Always its `advanced` profile: namespace 1.3.2, signed `KeyInfo`, v1 properties, `DataObjectFormat`, SHA-512 in references, policy v3.1, role `emisor` by default. Refuses co-signing, countersigning and invoices already signed |
| Facturae-PHP (third party) | Same shape, with SHA-512 and an optional signature time stamp |

- **FACe accepts baseline signatures with a policy in its own words.** But "B-Level" is the term of TS 103 171, which requires `SigningCertificate` **v1**; EN calls it B-B. AutoFirma, from the same administration, also says "B-Level" and means EN with V2, which is a hint and no more. No source says V2 is accepted: UNVERIFIED.
- eFACT asks for `SigningCertificate`, which the policy makes optional. Whether V2 satisfies it is UNVERIFIED.
- XAdES-T and B-T are not in FACe's list. Acceptance UNVERIFIED.
- No source shows SHA-256 as the hash of the policy. Acceptance UNVERIFIED.

### Which could be an oracle

| Candidate | Useful for | In the CI |
| --- | --- | --- |
| DSS | That the signature is valid and is B-B or B-T. Its default validation policy only warns if the hash of the policy document does not match. It does not know the rules of FacturaE. If it downloads the document it gets the wrong PDF (*inference*) | Yes |
| The FacturaE schemas | Position and number of signatures | Yes, if downloaded and not committed; their licence is UNVERIFIED |
| AutoFirma | That it reads and validates what we sign. It does not check the rules of the policy (UNVERIFIED in full) | Yes, as it is today |
| ETSI conformance checker | The EN side | No, by hand at the end |
| FACe's validator and VALIDe | The only ones that answer what is open in this section | **No**: web services that need an upload and a certificate @firma recognises, which a generated one is not |

No official validator can run locally, so our own tests have to assert the rules of §1.

## Recommendation

1. **FacturaE is XAdES baseline with a fixed recipe, not an exception.** The second spec adds a FacturaE operation on top of the first one's engine. Its result is always a valid B-B, and nothing changes in what XAdES creates.
2. **The recipe**:
   - enveloped, `ds:Signature` as the last child of the root;
   - three references: `URI=""` with only the enveloped transform, `SignedProperties`, and `KeyInfo`;
   - `KeyInfo` with the signing certificate, and the chain if the caller gives it;
   - `SigningTime`, `SigningCertificateV2`, policy v3.1, and a `DataObjectFormat` with `MimeType` for the invoice and for `KeyInfo`;
   - inclusive C14N 1.0 as in the samples, subject to #239.
3. **The policy is a constant**: identifier and the published SHA-1. The caller cannot set it.
4. **The role is an optional type with three values**, written in `SignerRoleV2` as `emisor`, `receptor` or `tercero`. Absent unless given.
5. **Cannot be expressed**: commitment types, another policy, other packagings, certified roles, co-signatures and countersignatures. The production place stays out unless #238 shows rFirma needs it.
6. **Refuse** what is not a `Facturae` root of a known namespace, and an invoice that already has a signature. Create for 3.2, 3.2.1 and 3.2.2 only. Validating the invoice against its schema is not our job.
7. **Signature algorithms**: those the XAdES spec offers that are in XMLDSig 1.1. Refuse RSA-PSS here, and SHA-1 for signatures and references.
8. **B-T through the ordinary augmentation**, with a note that FACe does not list it. No X-L.
9. **What XAdES needs from this**: an option to sign `KeyInfo`. EN allows it, so it can be a normal option of the first spec.
10. **Tests**: each row of §1 as an assertion, DSS for the level, the schemas for the structure, AutoFirma to read it. Invoices are made up, with no data of anyone.
11. **Before publishing it**, the maintainer checks one invoice by hand in an official validator. If V2 is rejected, that is a new decision, with the second spec's scope still open.

### Alternatives rejected

| Alternative | Why not |
| --- | --- |
| Write the v1 properties, as AutoFirma does | EN forbids them, and the policy does not require them. It is the fallback if the manual check fails, under its own name and never as baseline |
| v1 and V2 together | v1 is forbidden all the same, so it loses the level and gains nothing |
| Leave out `SigningCertificateV2` and rely on the signed `KeyInfo` | Meets the policy to the letter, not EN |
| A plain XAdES option such as `facturae: true` | Lets the caller mix it with forbidden options, as in AutoFirma's parameters |
| Let the caller build it from generic XAdES options | Each caller would have to know the hash, the three references and the roles |
| Compute the hash from the downloaded policy | The served PDF is not the one that was hashed |
| SHA-256 for the hash of the policy | Published and sound, but no evidence that any validator knows it. SHA-1 here identifies a known document |
| XAdES 1.2.2 namespace, as in the text | EN needs 1.3.2, and v3.1 allows later versions |
| Create with policy v3.0 | Only for formats no longer accepted |
| The X-L profile | Clashes with EN, and needs the OCSP and CRL clients |
| FACe or VALIDe in the CI | Uploads, real certificates and no local copy |

### For the maintainer

- **Do FACe and VALIDe accept `SigningCertificateV2` and `SignerRoleV2`?** The texts allow the combination and FACe's FAQ suggests it, but no source shows it. It takes one upload with a certificate they recognise, which is a decision only the maintainer can take.
- **If they reject V2**: no FacturaE in rades, or a separate legacy mode that is not baseline?
- **B-T**: offer it without evidence that FACe takes it, or leave FacturaE at B-B?
- **Our inventory has the wrong v3.0 hash** (§10.2); fix it on its own.

### UNVERIFIED

- Everything marked so above: V2, B-T and SHA-256 in the official validators, the ETSI checker on the reference to `KeyInfo`, the licence of the schemas, and AutoFirma's checks when it validates.
- Whether eFACT's and FACe's rules are still those of the documents cited.

## Sources

- FacturaE site: [signature policies and their hashes](https://www.facturae.gob.es/formato/politicas-firma-electronica), [schemas 3.2 to 3.2.2](https://www.facturae.gob.es/formato/ultima-version), [schemas and samples 3.0 and 3.1](https://www.facturae.gob.es/formato/versiones-anteriores)
- Archived originals of the policies: [v3.1](https://web.archive.org/web/20100411094553/http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf), downloaded and hashed; [v3.0](https://web.archive.org/web/20100328181853/http://www.facturae.es/es-ES/Documentacion/Politicas/Politicas/Versi%C3%B3n%203_0/PoliticaFirmaFormatoFacturaev3_0.pdf), SHA-1 taken from the archive's index
- [EN 319 132-1 V1.3.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf), TS 101 903 [V1.2.2](https://www.etsi.org/deliver/etsi_ts/101900_101999/101903/01.02.02_60/ts_101903v010202p.pdf) and [V1.4.2](https://www.etsi.org/deliver/etsi_ts/101900_101999/101903/01.04.02_60/ts_101903v010402p.pdf), [TS 103 171 V2.1.1](https://www.etsi.org/deliver/etsi_ts/103100_103199/103171/02.01.01_60/ts_103171v020101p.pdf), [XMLDSig 1.1](https://www.w3.org/TR/xmldsig-core1/) §6.1
- BOE: [Ley 25/2013](https://www.boe.es/buscar/act.php?id=BOE-A-2013-13722), [Orden HAP/492/2014](https://www.boe.es/buscar/act.php?id=BOE-A-2014-3373), [Orden HAP/1074/2014](https://www.boe.es/buscar/act.php?id=BOE-A-2014-6662), [RD 1619/2012](https://www.boe.es/buscar/act.php?id=BOE-A-2012-14696), [RD 238/2026](https://www.boe.es/buscar/act.php?id=BOE-A-2026-7295), [FacturaE 3.2.2](https://www.boe.es/buscar/doc.php?id=BOE-A-2017-9982)
- [FACe documents](https://administracionelectronica.gob.es/ctt/face/descargas): FAQ for providers, integration recommendations, SOAP manual `facturasspp`, manual for providers
- [AOC on eFACT signature errors](https://www.aoc.cat/en/blog/2024/errors-frequents-en-la-signatura-de-factures-electroniques-i-possibles-solucions/), [VALIDe](https://valide.redsara.es/valide/validarFirma/ejecutar.html), [Facturae-PHP](https://github.com/josemmo/Facturae-PHP/blob/master/src/Common/FacturaeSigner.php)
- DSS 6.5.1 and AutoFirma (`b4fe147c3`), read in their checkouts only for the behaviour quoted
