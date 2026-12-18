# What rFirma needs from ASiC to drop the Java bridge

Answers [#350](https://github.com/sgomez/rades/issues/350). Read from source on 2026-12-18, plus one probe run described in [Method](#method).

- **rFirma** at commit `35ac92da`. `R/` is `rfirma-app/src-tauri/src/`, `B/` is `rfirma-native-bridge/src/main/java/es/gob/afirma/nativebridge/`, `BT/` is `rfirma-native-bridge/src/test/java/es/gob/afirma/nativebridge/`, `RT/` is `rfirma-app/src-tauri/tests/`.
- **AutoFirma** at tag `v1.9.2`, the version rFirma pins (`rfirma-native-bridge/pom.xml:21`). `AU/` is `afirma-core/src/main/java/es/gob/afirma/core/signers/asic/ASiCUtil.java`, `AC/` is `afirma-crypto-cades/src/main/java/es/gob/afirma/signers/cades/asic/`, `AM/` is `afirma-crypto-cades-multi/src/main/java/es/gob/afirma/signers/multi/cades/asic/`, `AX/` is `afirma-crypto-xades/src/main/java/es/gob/afirma/signers/xades/asic/`, `AT/` is `afirma-server-triphase-signer-core/src/main/java/es/gob/afirma/triphase/signer/processors/`.
- **EN** is EN 319 162-1 V1.1.1.

## Short answer

- rFirma reaches ASiC in one way only: **`sign` into a new ASiC-S**, with CAdES or with XAdES, at B-B or B-T. No ASiC-E, no co-signature, no countersignature, no augmentation, no reading and no validation.
- AutoFirma's containers break EN A.1: **`mimetype` is deflated**, with a data descriptor. Its CAdES co-signer swaps the data and signature names, and nothing checks the data file name.
- rades has to **read** those containers for C-14. In the other direction, AutoFirma's validator cannot judge any ASiC, not even its own, so it cannot be the container's oracle.

## Paths to the bridge

| Path | ASiC | Source |
| --- | --- | --- |
| Site protocol and local batch, `sign` | `format=CAdES-ASiC-S` or `XAdES-ASiC-S`, named by the site. `auto` never picks either | `R/site/domain/protocol/format.rs:44`, `:63`, `:95-102`; `R/signing/domain/bridge.rs:133-147` |
| Site protocol, `cosign` / `countersign` | CAdES: AutoFirma's three-phase processor refuses both (`BT/CadesVariantsTest.java:85-94`). XAdES: no guard and no test; the XML processor gets the ZIP (`B/XadesBridge.java:457`) | `R/site/domain/protocol/operation/guards.rs:55-67` lets an XAdES-ASiC-S countersignature through |
| `checkSignatures` and validation | Refused: `Format::validated()` excludes both ASiC formats, and the site gets `CouldNotValidate` | `R/signing/domain/bridge.rs:200-206`, `R/site/application/errand/desk/confirmation.rs:66-69`, `B/ValidationBridge.java:125-133` |
| Main window, command line | None. The command line signs PAdES, CAdES, XAdES enveloping and FacturaE | `R/desktop/application/command_line/signing.rs:192-206` |
| Remote batch, `-tri` formats | None: the site's server signs | `R/site/domain/triphase_server.rs` |

rFirma's collection of real site requests has no ASiC (`docs/casos-de-sedes-reales.md`). The evidence of use is what rFirma offers on purpose and tests: `RT/conformance_sign.rs:144-194`, `RT/native_cycle_cades.rs:182-204`, `RT/native_cycle_xades.rs:163-183`, and the conformance check `an_asic_s_container_packages_the_signature_next_to_the_data` (`rfirma-conformance/catalogue/firma.toml:848-860`).

### What crosses for `sign`

| Option | Behaviour | Source |
| --- | --- | --- |
| Signature | CAdES: forced to detached (`mode=explicit`), then put in `META-INF/signature.p7s`. XAdES: forced to externally detached against the data file's name, with `KeyName` in `KeyInfo` and `KeyInfo` unsigned, inside `asic:XAdESSignatures` in `META-INF/signatures.xml` | `B/CadesBridge.java:242-256`; `B/XadesBridge.java:414-446`; `AX/AOXAdESASiCSSigner.java:276-295` |
| Data file name | The site's `asicsFilename`, passed through unchecked. Without it, `dataobject.<ext>`, with the extension sniffed from the content, `bin` if unknown. rFirma never sets it | `AU/:51-60`, `:99-105` |
| B-T | `tsaURL` stamps the CAdES or XAdES signature before the container is closed. If the stamp fails, there is no signature | `B/CadesBridge.java:239-256`, `B/XadesBridge.java:272-280`; rFirma's ADR-0030, rule 3 |
| Everything else | The CAdES or XAdES options of an ordinary signature: algorithm, policy, roles, digest | `B/CadesBridge.java:100-115`, `B/XadesBridge.java:431-440` |
| Saved file | `<name>.asics` | `R/site/domain/protocol/format.rs:87`; `AC/AOCAdESASiCSSigner.java:117-119` |

## What AutoFirma creates

From the code, and confirmed by the probe:

| Aspect | AutoFirma 1.9.2 | EN 319 162-1 | Source |
| --- | --- | --- | --- |
| Form | ASiC-S only. No ASiC-E, no `timestamp.tst`, no `ASiCManifest` | §4.3, §4.4 | `AU/` is the whole container layer |
| Entries | `mimetype`, the data file, the signature file, in that order. No `META-INF/` directory entry | §4.3.3.2: allowed | `AU/:93-115` |
| `mimetype` content | `application/vnd.etsi.asic-s+zip` | §4.3.3.1(1)(a): allowed | `AU/:28`, `:94-96` |
| `mimetype` encoding | **Deflated**, flag bit 3 set, sizes zero in the local header | A.1: "shall not be compressed". The offset-18 length of A.1's NOTE reads 0 | `java.util.zip.ZipOutputStream` defaults; probe |
| Other entries | Deflated, with data descriptors | §5.3.1(a), ISO/IEC 21320-1: deflate allowed | probe |
| ZIP comment | `mimetype=application/vnd.etsi.asic-s+zip` | §4.3.3.1(3): "may contain `mimetype=` followed by the original media type of **the signed file object**". The value is the container's type, not the data's | `AU/:91` |
| Data file name | Unchecked: `../evil.txt` goes into the ZIP as given | §4.3.3.2(2): one data file "at the root level" | `AU/:99-110`; probe |
| Signature file | `META-INF/signature.p7s` or `META-INF/signatures.xml` | §4.3.3.2(4b, 4c) | `AU/:33-36` |
| XAdES root | `asic:XAdESSignatures` in `http://uri.etsi.org/02918/v1.2.1#` | §5.3.2.3, Annex A schema | `AX/AOXAdESASiCSSigner.java:290-293` |
| CAdES inside | `content-type`, `message-digest`, `signing-certificate-v2`, `signing-time`, `content-hints`. B-B shaped | §5.3.2.2(a) | probe |
| XAdES inside | v1 `SigningCertificate`, SHA-512 references, inclusive C14N, reference `URI` = data file name. Not baseline, as [#238](https://github.com/sgomez/rades/issues/238) found for every XAdES of rFirma | §5.3.2.3(a, b) | probe |

### Co-signature and countersignature

rFirma never reaches them (see above), but AutoFirma's desktop app does, so such containers exist:

- **CAdES**: one-phase co-signature and countersignature rewrite the container with the **two names swapped**: the data goes to `META-INF/signature.p7s` and the signature to the data's name (`AM/AOCAdESASiCSCoSigner.java:53-58`, `AM/AOCAdESASiCSCounterSigner.java:53-58`; confirmed by the probe). The result is not an ASiC container. The three-phase processors refuse both operations (`AT/CAdESASiCSTriPhasePreProcessor.java:73-132`).
- **XAdES**: one-phase co-signature adds a sibling `ds:Signature` to `signatures.xml` and keeps the names. Its URI dereferencer only knows `dataobject.xml` (`AX/AOXAdESASiCSSigner.java:132-133`); other names were not tried. The three-phase processor refuses both operations (`AT/XAdESASiCSTriPhasePreProcessor.java:83-148`).
- Each operation rebuilds the whole ZIP from the extracted data and signature (`AU/:70-119`); nothing is copied byte for byte.

## What AutoFirma reads

| Call | Behaviour | Source |
| --- | --- | --- |
| Data | The **first** entry that is not `mimetype`, `signature.p7s` or `signatures.xml` | `AU/:175-198`, `:204-228` |
| Signature | The entry with the exact name | `AU/:142-169` |
| `AOCAdESASiCSSigner.isSign` | Always `false`: it extracts `signature.p7s` and then asks itself again, so it looks for a ZIP inside the CMS. `AOSignerFactory` does not recognise a CAdES-ASiC-S container | `AC/AOCAdESASiCSSigner.java:91-100`; probe |
| `AOXAdESASiCSSigner.isSign` | Works | `AX/AOXAdESASiCSSigner.java:223-233`; probe |
| Validator (`SignValiderFactory`) | No ASiC branch: a ZIP goes to the binary validator, which answers "no signature in the document" for both of AutoFirma's own containers | `afirma-crypto-validation/.../SignValiderFactory.java:39-64`; probe |

The probe contradicts two of rFirma's tier-C tests, which hand the whole container to AutoFirma's validator and expect it to pass (`RT/native_cycle_cades.rs:203`, `RT/conformance_sign.rs:185`, through `rfirma-native-bridge/testbench/validate.sh`). Those tests need the token and were not run here; rFirma should check them.

## Round trip (C-14)

**AutoFirma to rades.** Reading every container above needs:

- a deflated `mimetype` with a data descriptor, which no conforming container has;
- data descriptors on every entry, with sizes only in the central directory;
- a ZIP comment, and no `META-INF/` directory entry;
- refusing a data name with `/` or `..` and the swapped co-signed CAdES container. Both are errors, not containers.

The signature inside is AutoFirma's ordinary detached CAdES or externally detached XAdES. rades already reads both (M3, M10).

**rades to AutoFirma.** Given AutoFirma's reader, a rades ASiC-S must have:

- no entry besides `mimetype`, the data file and the signature file. A `META-INF/` directory entry, or any other file, would be taken for the data if it comes first;
- the data file before any other non-signature entry.

A stored `mimetype` and no ZIP comment are fine for `java.util.zip`. AutoFirma's validator cannot judge the container, so the oracle there is narrower: extract with `ASiCUtil`, then judge the CAdES with the data, as `BT/CadesVariantsTest.java:46-53` does. For XAdES, AutoFirma can only open the container and list its signers (`isSign`, `getSignersStructure`). The verdict on the container itself belongs to DSS.

## Recommendation

1. **rFirma's switch needs ASiC-S creation only**: one data file and one CAdES or XAdES signature file, B-B and B-T. B-T is the inner signature's time stamp, which rades already makes (O-11 for CAdES and XAdES). CAdES-ASiC-S and XAdES-ASiC-S move together, because the container is the same.
2. **The caller names the data file.** rades checks the name: a single segment, not `mimetype`, not under `META-INF/`, with no `/`, `\` or `..`. rades does no content sniffing; rFirma keeps AutoFirma's `dataobject.<ext>` default if it wants it.
3. **What rades writes**: `mimetype` first, stored, with no extra field, containing `application/vnd.etsi.asic-s+zip`; then the data file, then the signature file; no directory entries and no ZIP comment.
4. **rades reads AutoFirma's containers** (deflated `mimetype`, data descriptors, comment). This is the "old forms are read, not created" rule of the map.
5. **Oracles**: DSS judges the container; AutoFirma checks the inner CAdES through `ASiCUtil` and opens XAdES containers. Fixtures come from AutoFirma 1.9.2 with the test PKI, generated by hand like `oracles/autofirma/Generate.java`.
6. The map's wider scope (O-06, O-11 inside a container, ASiC-E, time-stamp-only containers) stays, but **rFirma is not a reason to build it first**. Order: create ASiC-S, read, O-11, O-06, ASiC-E.

**Rejected**:

- **Matching AutoFirma's bytes** (deflated `mimetype`, container type in the comment): they break A.1, and the standard wins.
- **Sniffing the data's media type in rades** to pick a name or a `mimetype`: that is rFirma's choice, and the standard allows `application/vnd.etsi.asic-s+zip` for any data with `.asics`.
- **Accepting a data name as given**, as AutoFirma does: `../` escapes the container's root.
- **Using AutoFirma's validator as the container's oracle**: it rejects its own containers.
- **Building co-signature or countersignature in ASiC for rFirma's sake**: rFirma refuses both today, as AutoFirma's three-phase processors do.

**To decide**:

1. Adding a signature (O-06) to an AutoFirma container: the map copies every foreign entry byte for byte, which keeps a deflated `mimetype`. Rewriting `mimetype` stored treats it as rades' own metadata, not a foreign entry. Recommended, because the standard wins.
2. Whether reading reports a deflated `mimetype` as a deviation, or reads it silently until M13 judges it.
3. Whether rFirma refuses XAdES-ASiC-S co-signatures and countersignatures explicitly. Today they reach the XML processor with a ZIP.

## Method

Read from source, except for one probe: a throwaway JBang script against AutoFirma 1.9.2 from Maven Central, with every `afirma-*` module pinned to 1.9.2. A mixed classpath with `afirma-core` 1.9 fails with `NoSuchMethodError` in the co-signer. The probe signed with a fresh RSA key from `keytool`, made CAdES and XAdES ASiC-S containers and their co-signatures, dumped the local headers, and called `isSign`, `AOSignerFactory` and `SignValiderFactory`. Nothing it produced is committed. JDK 17's `ZipOutputStream` gives the same headers on its own.
