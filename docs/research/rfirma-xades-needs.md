# What rFirma needs from XAdES and FacturaE to drop the Java bridge

Answers [#238](https://github.com/sgomez/rades/issues/238). Read from source on 2026-12-16; nothing was run.

- **rFirma** at commit `a1c5c24e`. `R/` is `rfirma-app/src-tauri/src/`, `B/` is `rfirma-native-bridge/src/main/java/es/gob/afirma/nativebridge/`, `T/` is `rfirma-conformance/catalogue/firma.toml`, its conformance tests.
- **AutoFirma** at tag `v1.9.2`, the version rFirma pins (`rfirma-native-bridge/pom.xml:21`). `AX/` is `afirma-crypto-xades/src/main/java/es/gob/afirma/signers/xades/`, `AT/` is `afirma-server-triphase-signer-core/src/main/java/es/gob/afirma/triphase/signer/`.
- **EN** is EN 319 132-1 V1.3.1. Letters such as (i) are the requirements of its clause 6.3.

## Short answer

- rFirma needs B-B in the four packagings, co-signatures, countersignatures and signature policies. It also needs **B-T**, unlike PAdES: a site's `tsaURL` already stamps XAdES signatures.
- **Nothing rFirma signs in XAdES today is baseline.** It never passes `profile` on, so AutoFirma always uses XAdES v1 properties, which EN forbids. The switch changes the output of every signature.
- The bridge stays after this spec for XAdES in ASiC-S (M5) and for validity verdicts (M13). AGE-policy and FacturaE signatures are in doubt, because they may require the v1 properties.

## Paths to the bridge

| Path | What crosses | Source |
| --- | --- | --- |
| Main window | No XAdES: it signs only PDF | `R/signing/application/session.rs:65-70` |
| Site protocol and local batch | Every key the site declares, except `headless`, `mandatoryCertSelection`, `profile` and `filenameActualName` | `R/site/domain/protocol/operation/properties.rs:35-45`, `R/site/application/local_batch.rs:92-124` |
| Command line | The keys of `-config`, through the same filter. Sign and cosign only | `R/desktop/application/command_line/config.rs:10-27` |
| Remote batch, `XAdEStri`, `FacturaEtri` | Nothing: the site's server signs | `R/site/domain/triphase_server.rs:30-72` |

There is no whitelist for XAdES, so **reaching the bridge is not evidence of use**. The evidence below is what rFirma offers, handles on purpose or tests. Its collection of real site cases has no XAdES (`docs/casos-de-sedes-reales.md`).

**Packaging.** The site's `format` key wins if it names one of the four packagings; otherwise the name of the format decides (`R/signing/adapters/ffi.rs:463-520`, rFirma's ADR-0029). `XAdES` alone means enveloping (`R/site/domain/protocol/format.rs:38-70`). Externally detached can only be asked for through the `format` key.

**Automatic format.** A site's `auto` signs an invoice as FacturaE (`R/site/domain/protocol/format.rs:95-102`). The command line's `auto` signs it as XAdES enveloping (`R/desktop/application/command_line/signing.rs:192-206`).

## Needed for the switch

| Option | Evidence |
| --- | --- |
| Enveloping, over XML and over binary data | The default (`T/:741`, `:1297`) |
| Enveloped, whole document | `T/:756`. Refused over data that is not XML (`T/:933`) |
| Internally detached: data and signature side by side | `T/:772`. AutoFirma's "detached" is this |
| Externally detached, with `uri` and the digest given by the caller | `T/:788` |
| RSA and ECDSA with SHA-256, SHA-384 and SHA-512 | `T/:252`, `:266`, `:308`. The command line defaults to SHA-512 |
| XPath, base64, enveloped and canonicalization transforms, declared by the site | `xmlTransforms` (`T/:803`) |
| Signature policy, with a SHA-1 policy hash | `expPolicy=FirmaAGE` (`T/:1329`, `:1344`) |
| Claimed roles, place, commitment types, data MIME type and OID | Pass-through. Roles and place are tested only in FacturaE (`T/:818`) |
| Co-signature | `T/:47` |
| Countersignature of the leaves or of the whole tree | `T/:61`. A site's default is the leaves (`R/site/domain/protocol/operation/sign.rs:302-308`). It can need several signature values (`B/XadesBridge.java:50-57`), which ADR-0002 already allows |
| Both of them over signatures AutoFirma made | They are what exists today: v1 properties, SHA-512 references, inclusive C14N |
| B-T when signing | `tsaURL` (`B/XadesBridge.java:139-141`, `273-276`). Not for cosign, countersign or FacturaE. If the stamp fails, there is no signature (rFirma's ADR-0030) |
| FacturaE: sign only | `T/:818`, `:833`, `:974`, `:987`. Cosign and countersign are refused (`T/:1401`, `:1416`). Its rules are [#240](https://github.com/sgomez/rades/issues/240) |

rFirma has to change too: today the bridge does the time-stamp request, and rades does no I/O.

## Useful later

Pass-through options with no test or other sign of use in rFirma. The map's scope already includes `ds:Manifest`; rFirma is not a reason to build it first.

| Option | AutoFirma key |
| --- | --- |
| `ds:Manifest` with several references, all digests given by the caller | `useManifest`, `uriN`, `mdN` (`AX/XAdESSigner.java:940-993`) |
| Signing one node by its `Id` | `nodeToSign` |
| Choosing where an enveloped signature goes | `insertEnvelopedSignatureOnNodeByXPath` |
| XPath Filter 2.0 | `xmlTransforms` |
| Choosing the canonicalization and the reference digest | `canonicalizationAlgorithm`, `referencesDigestMethod` |
| `KeyInfo` with or without `KeyValue`, signed or not | `addKeyInfoKeyValue`, `keepKeyInfoUnsigned` |

## Not needed

- **Network access**: AutoFirma downloads `uri` when there is no data (`AX/XAdESSigner.java:1588-1675`) and the document's stylesheets (`:421-448`). The caller gives the bytes or the digest.
- **SHA-1**: rFirma signs with it only if the person turned it on (`R/site/domain/protocol/operation/guards.rs:112-122`). The same goes for `mode=explicit`, which signs the SHA-1 of the data instead of the data (`guards.rs:70-87`).
- **Old namespaces** (`xadesNamespace`, `signedPropertiesTypeUrl`), `KeyName`, and `X509IssuerSerial` outside `X509Data` (`AX/AOXMLAdvancedSignature.java:150-159`).
- **Names and encoding of the output**: `RootXmlNodeName` and its variants, `outputXmlEncoding`.
- **The grammar of `extraParams`** and the expansion of `expPolicy`: they are rFirma's, as in CAdES and PAdES.

## What AutoFirma produces by default

rFirma's table of options (`docs/afirma/1.9.2/12-extraparams-por-formato.md`) is wrong on three defaults. The code says:

| Default | rFirma's document | Code |
| --- | --- | --- |
| Packaging | Detached | **Enveloping** (`AX/XAdESSigner.java:265-266`) |
| Digest of the references | SHA-256 | **SHA-512** (`AX/XAdESConstants.java:112`) |
| Canonicalization | Exclusive | **Inclusive C14N 1.0** (`AX/XAdESSigner.java:275-279`) |

In every packaging except FacturaE, where noted:

- References to the data, to `SignedProperties` and to `KeyInfo` (`AX/XAdESSigner.java:345-350`).
- `KeyInfo` with the whole chain and, for RSA only, a `KeyValue` (`AX/AOXMLAdvancedSignature.java:115-161`).
- `SigningCertificate`, `SignerRole` and `SignatureProductionPlace`, all v1 (`AX/XAdESUtil.java:742-799`, `AX/XAdESCommonMetadataUtil.java:45-95`).
- One `DataObjectFormat` for the data (`AX/XAdESSigner.java:1389-1426`).

| Packaging | What it looks like | `AX/XAdESSigner.java` |
| --- | --- | --- |
| Enveloping | `ds:Signature` is the root. XML goes inside `ds:Object` with a C14N transform; anything else, as base64 text with the base64 transform. Reference type `#Object` | `523-609`, `684-754` |
| Detached | A new root, `<AFIRMA>`, holds `<CONTENT Id>` with the data and the signature beside it | `462-493`, `824-852` |
| Enveloped | URI `""`, or `#Id` if the root has one. Transforms: enveloped-signature, C14N, and an XPath that leaves out every `ds:Signature`, so later co-signatures do not break it. The signature goes at the end of the root | `1039-1160` |
| Externally detached | `uri` as given, the data taken as its digest, no transforms | `922-1029` |
| FacturaE | Enveloped with only the enveloped-signature transform | `1055`, `1074` |

Later signatures:

- **Co-signature**: repeats the references and transforms of the first signature (`AX/XAdESCoSigner.java`). Over an enveloping one, it copies the data into the new signature (`:514-535`) and wraps both in `<AFIRMA>` (`:236-248`).
- **Countersignature**: reference to `SignatureValue` with a C14N transform, plus a `DataObjectFormat` (`AX/XAdESCounterSigner.java:590-805`).
- **Time stamp**: a `SignatureTimeStamp` on the first signature (`AX/XAdESTspUtil.java:69-164`).
- **Refusals**: signing an XML that already has a signature is refused and must be a co-signature (`AT/xades/XAdESTriPhaseSignerServerSide.java:182-193`).

AutoFirma parses and writes the whole document again. rades keeps the original bytes, which is stricter and safer.

## Where it clashes with the standard

The standard wins. This is what rades leaves uncovered:

| AutoFirma | EN | Who would notice |
| --- | --- | --- |
| `SigningCertificate`, `SignerRole`, `SignatureProductionPlace` v1 | Shall not be present; V2 instead (i, j) | Sites whose validator reads only v1. AGE-policy and FacturaE receivers, if their policies require v1 |
| `DataObjectFormat` in a countersignature | None when it signs only the signature value (k) | Nobody expected |
| Stylesheet references without `DataObjectFormat` | One per signed data object (k) | Nobody: rades does not sign stylesheets on its own |
| Namespaces 1.1.1 and 1.2.2 | Only 1.3.2 and 1.4.1 | Sites that ask for them by key. None known |
| SHA-1 signatures and digests | Not forbidden: it only points to TS 119 312. Leaving it out is rades's choice | Sites that ask for SHA-1. rFirma needs another route or must refuse them |

No clash: inclusive C14N, the XPath transform, `KeyValue`, a signed `KeyInfo` and the whole chain are all allowed (a to g). Whether a signed `KeyInfo` counts as a signed data object that needs its `DataObjectFormat` is for [#236](https://github.com/sgomez/rades/issues/236).

**AGE policy.** When it expands `expPolicy=FirmaAGE`, AutoFirma forces the advanced profile because policy 1.9 "is not compatible with the baseline profiles", and changes enveloping to detached (`ExtraParamsProcessor.java:261-282` in `afirma-core`). That is AutoFirma's comment, not the policy's text, which was not read here.

**Mixed documents.** A rades co-signature beside an AutoFirma one leaves v1 and V2 properties in the same file. Each signature is judged on its own, so EN allows it.

## Reading existing signatures

| What rFirma reads | Source |
| --- | --- |
| Is it XAdES? Every signature must have `QualifyingProperties`; plain XMLDSig is not read | `AX/AOXAdESSigner.java:1164-1201` |
| The tree of signatures and countersignatures | `B/PreviousSignaturesBridge.java:387-452` |
| Per signature: subject, issuer, serial number, certificate dates, algorithm, profile | `B/PreviousSignaturesBridge.java:366-385` |
| Declared signing time. Time stamps are **not** read, unlike what the signing side produces | `B/PreviousSignaturesBridge.java:366-385` |
| Dates of every certificate in `KeyInfo`, and whether the shown certificate's key verifies the signature | `B/PreviousSignaturesBridge.java:466-517`, `B/XmlSignerKeyBinding.java:23-39` |
| Use of a broken digest (MD5) | `B/PreviousSignaturesBridge.java:473` |
| Verdict: valid, expired or invalid, with a reason | `R/signing/domain/document_signatures.rs:4-100` |

Two more callers ask only for the verdict: a site's `checkSignatures=true`, before a co-signature, and the command line's `verify` (`R/signing/adapters/ffi.rs:347-376`).

Everything except the verdict is a fact rades can give in this spec. The verdict is M13.

## Recommendation

1. Specify B-B in enveloping, enveloped, internally detached and externally detached form, over XML and binary data. For externally detached, the caller gives the URI and the digest.
2. **Include B-T**, with the request out and the response in, as in CAdES. Without it, sites that send `tsaURL` stay on the bridge.
3. Create only V2 properties. Default to SHA-256 or stronger, and do not copy AutoFirma's defaults for their own sake.
4. In enveloped signatures, exclude every `ds:Signature` from the digest, as AutoFirma does. Otherwise the second signature breaks the first.
5. Cosign and countersign over AutoFirma's signatures, with explicit targets from the signer tree, and test both against files AutoFirma generates with test keys.
6. Take transforms, policy, roles, place, commitments and data format as typed options. rFirma translates the site's keys.
7. Give the facts of "Reading existing signatures", including the time stamps rFirma does not read yet.
8. Put `ds:Manifest`, signing one node and the insertion point last in the spec: nothing in rFirma shows their use.

Alternatives rejected:

- **Leave B-T for later**, as rFirma's PAdES needs allowed: here it would lose something that works today.
- **An option to create v1 properties in XAdES**: it would let callers ask for signatures that are not baseline. If FacturaE needs them, they belong to FacturaE.
- **Match AutoFirma's output** element by element, or write the document again: it copies what the standard forbids, and the map requires keeping the original bytes.
- **Accept `extraParams`**: it brings AutoFirma's grammar and its defaults into rades.
- **Fetch URIs or stylesheets**: rades does no I/O, and a document should not decide what is downloaded.

## For the maintainer to decide

1. **AGE policy.** Either rades signs it with V2 properties and the risk that a validator rejects them, or those requests stay on the bridge. Reading the policy's text and trying a public validator would settle it.
2. **Co-signing an enveloping signature.** Two root signatures need a new root around them. Adding one keeps the original bytes, but the document gets a root that nobody asked for. Either rades adds it, under a name to choose, or it refuses.
3. **The switch before M13.** XAdES signing can leave the bridge while reading stays on it, or both wait for the verdicts.
4. **No real XAdES case.** rFirma has no recorded request from a real site, so "needed" rests on its tests and code. A few real requests, without personal data, would confirm the order.
