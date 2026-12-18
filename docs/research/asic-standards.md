# What the standards require of an ASiC container at B-B and B-T

Resolves [#349](https://github.com/sgomez/rades/issues/349). Researched 2026-12-18 from the texts listed in [Sources](#sources).

**P1** is EN 319 162-1 V1.1.1 and **P2** EN 319 162-2 V1.1.1, both 2016-04 and still the latest published. **T2** is TS 119 164-2 V2.1.1, **T3** TS 119 164-3 V1.1.1. **ODF** is OpenDocument 1.2 Part 3, which P1 makes normative for `manifest.xml` and for relative references. *Inference* marks what follows from the text but is not written in it.

Where an excerpt of the schema in P1 and the schema file differ, the file wins (P1 §A.3). The file in `en_31916201v010101p0.zip` matches the SHA-256 that P1 prints.

## 1. The ZIP

| Rule | Strength | Source |
| --- | --- | --- |
| A ZIP per APPNOTE 6.3.3 | shall | P1 §4.2 (1) |
| No split or multiple volumes | shall not | P1 §4.2 (2a) |
| File names and comments in UTF-8 | shall | P1 §4.2 (2b); APPNOTE bit 11 says so in each entry |
| Compression method 0 (stored) or 8 (deflate) only | should; **shall** at baseline through ISO/IEC 21320-1 | P1 §4.2 (2c), Table 1 (a) |
| Compliant with ISO/IEC 21320-1 | shall, every baseline container | P1 §5.3.1 Table 1 (a); T2 `BCS/1` |
| No encryption | shall, through ISO/IEC 21320-1 | P1 Table 1, note |

ISO/IEC 21320-1 is a profile of APPNOTE 6.3.3. Its full text is behind ISO's licence click-through and was not read. Its preview gives the scope and the normative references (APPNOTE 6.3.3, ISO/IEC 10646, RFC 1951). The restrictions beyond what P1 restates (stored or deflate only, no encryption) come from a secondary source (Wikipedia): no PKWARE digital signatures, no patched data, no spanning. **What it says about ZIP64 and data descriptors is UNVERIFIED.**

### `mimetype`

Optional in every form (P1 §4.3.3.2 (1), §4.4.3.2 (1), §4.4.4.2 (1)). When present (P1 §A.1):

- it is the first entry, and the file starts with `50 4B 03 04`;
- it is stored, never compressed or encrypted;
- its local header has no extra field (length 0 at offset 28), so the name is at offset 30 and the value at offset 38, with its length at offset 18. *Inference*: the local header holds the real sizes, so no data descriptor (bit 3) on this entry.

| Form | Value | Source |
| --- | --- | --- |
| ASiC-S | `application/vnd.etsi.asic-s+zip`, or the media type of the data object (see below) | P1 §4.3.3.1 (1) |
| ASiC-E with XAdES | `application/vnd.etsi.asic-e+zip`, or the media type of the container signed (an ODF one, say) | P1 §4.4.3.1 (2) |
| ASiC-E with CAdES or time assertions | `application/vnd.etsi.asic-e+zip` only | P1 §4.4.4.1 (2) |

**The ASiC-S rule contradicts itself.** Read literally, §4.3.3.1 (1) keeps `asic-s+zip` for a `.zip` extension or a data object with no media type, and asks for the data object's own type (`application/pdf`) otherwise. Annex B, B.1.1 and B.1.2, puts a PDF in an ASiC-S with `asic-s+zip`, and T2 `BCS/3` cites "point 2) b)", which does not fit. TS 102 918 §5.2.1 (2), its predecessor, let the implementer choose either.

### Extension and ZIP comment

| Form | Extension | Source |
| --- | --- | --- |
| ASiC-S | `.asics`; `.scs` for 3-character systems; `.zip` "to be handled manually". **Baseline: `.asics`, shall** | P1 §4.3.3.1 (2), Table 2; T2 `ASiC-S/BCS/2` |
| ASiC-E | `.asice`; `.sce`. **Baseline: `.asice`, shall** | P1 §4.4.3.1 (1), §4.4.4.1 (1), Table 5; T2 `ASiC-E/BCS/2` |

The archive comment may say `mimetype=<type>` (P1 §4.3.3.1 (3), §4.4.3.1 (3), §4.4.4.1 (3)). In ASiC-S a data object that is itself a ZIP may carry `mimetype=` in each entry's file comment (P1 §4.3.2). All optional.

The extension belongs to the file name, which the caller chooses (*inference*: a library can suggest it, not enforce it).

### Names and references

- Every container has a `META-INF` folder at the root (P1 §4.1.1).
- References inside the container are relative URIs, resolved as in ODF §3.7. Those in `META-INF` resolve against the root, not against `META-INF`: `document.xml` and `/document.xml` both name a root file (P1 §A.6).
- **References to data outside the container shall not be allowed** (P1 §A.6).
- `*` in a name means any string, the empty one included (P1 §A.6). So `META-INF/signatures.xml` matches `*signatures*.xml`.
- *Inference*: a name with a space or a non-ASCII character goes percent-encoded in a URI (RFC 3986 via ODF §3.7), and is decoded to find the entry.

## 2. ASiC-S

One data object at the root, the only root entry besides `mimetype` (P1 §4.3.3.2 (2); T2 `ASiC-S/BCS/5`). It may be a ZIP, an ODF or another ASiC (P1 §4.3.2). `META-INF` holds **exactly one** of (P1 §4.3.3.2 (4)):

| File | Content | Covers |
| --- | --- | --- |
| `META-INF/signature.p7s` | One CAdES object (`SignedData`) with one or more **detached** signatures | The data object |
| `META-INF/signatures.xml` | Root `asic:XAdESSignatures` with one or more detached `ds:Signature` | The whole data object |
| `META-INF/timestamp.tst` | One RFC 3161 token, RFC 5816 allowed | The data object |
| `META-INF/evidencerecord.ers` / `.xml` | An evidence record | Out of scope (map) |

The building block also allows `ASiCArchiveManifest` files, external revocation data and "other application specific information" in `META-INF` (§4.3.3.2 (5)). **Baseline forbids them**: "No other element shall be present in the container" besides the signature file, `mimetype` and the data object (Table 3 (b), Table 4 (c)). So a baseline ASiC-S has no `manifest.xml`.

### With CAdES (Table 3)

- `META-INF/signature.p7s`, cardinality 1. B.1.1 and B.1.3 write `signatures.p7s`; the normative text and Table 3 say `signature.p7s`.
- Every signature in it is a CAdES baseline signature of the container's level (Table 3 (a)). Co-signatures are more `SignerInfo` in the same `SignedData` (P1 §4.1.2: "one CAdES object"; TS 102 918 §5.2.2 (3b) said so explicitly).

### With XAdES (Table 4)

- `META-INF/signatures.xml` with one `asic:XAdESSignatures`, whose children are one or more `ds:Signature` (schema: `maxOccurs="unbounded"`, no other child).
- **Each signature shall reference the data object explicitly** with a `ds:Reference` in `SignedInfo` (Table 4 (b)). The building block allows a reference with no `URI` that implies the data object (§4.3.3.2 (4c)); baseline does not.
- Any canonicalization of a descendant of a `ds:Signature` is computed with the signature in place, as a child of `asic:XAdESSignatures`. Exclusive canonicalization may be used, and then excludes the ancestor's context (§4.3.3.2 (4c)). *Inference*: with inclusive C14N the namespace declarations of the root enter `SignedInfo`, the `SignedProperties` reference and the `SignatureValue` a time stamp covers; with exclusive C14N they do not.

## 3. ASiC-E with XAdES

The only ASiC-E that is a baseline container (P1 §5.1: "All ASiC baseline container levels are defined for ASiC-S with CAdES, ASiC-S with XAdES and ASiC-E with XAdES"; T2 §6.1 note).

| Item | Baseline | Source |
| --- | --- | --- |
| Data objects | ≥ 1 outside `META-INF`; signed objects may also sit inside `META-INF` | P1 §4.4.2 (2), Table 5 (a) |
| Signature files | ≥ 1 `META-INF/*signatures*.xml`, each with ≥ 1 XAdES baseline signature | P1 §4.4.3.2 (2), Table 5 (b) |
| Root of each signature file | `asic:XAdESSignatures`, 1 per file | Table 5 (d) |
| References | Each signature references its data objects explicitly in `SignedInfo` | Table 5 (c) |
| `META-INF/manifest.xml` | **shall be present**, as ODF specifies | Table 5 (e); T2 `ASiC-E/BSC/X3` |
| Other files in `META-INF` | Allowed if their name contains none of `signature`, `timestamp`, `manifest`, `container.xml` (any case) and no validation needs them | P1 §4.4.3.2 (5d), Table 5 (e) |

The building block lets a signature reach its data objects through a signed `ds:Manifest` (§4.4.3.2 (2)). Baseline asks for explicit references in `SignedInfo` (Table 5 (c)); TS 103 174 §8.3.1 (c) said "directly". *Inference*: a manifest is not baseline here.

The building block also allows other roots: ODF `document-signatures`, OCF `signatures`, any element whose content is sibling `ds:Signature`, or a bare `ds:Signature` (§4.4.3.2 (3)). Baseline takes `asic:XAdESSignatures` alone (Table 5 (d); its note: that root "implies that the other options … cannot be used"). The canonicalization rule of ASiC-S applies as well.

### `manifest.xml` (ODF §3.2, §3.3, §4.8)

- Root `manifest:manifest`, `manifest:version="1.2"`.
- Exactly one `manifest:file-entry` per file in the package, except `mimetype` and files under `META-INF/`, which need not be listed. Never an entry for `mimetype` or for the manifest itself.
- An entry with `full-path="/"` for the package: should, and **shall when `mimetype` exists**, with `media-type` equal to the content of `mimetype`.
- `full-path` uses the syntax of the ZIP central directory's file names.
- T2 `ASiC-E/BSC/X4`: the media types in `manifest.xml` shall be "coherent" with the objects. *Inference*: equal to each signature's `DataObjectFormat/MimeType` for the same file.

P1 §4.4.3.2, note 4: listing the signature files in `manifest.xml` is optional, "in this way it is possible to protect the container's content signing manifest.xml while allowing to add later signatures". **Nothing in P1 or T2 requires a baseline signature to sign `manifest.xml`.** T3 §6.3.2 asks it of the *extended* XAdES cases only.

## 4. ASiC-E with CAdES (additional container)

Not a baseline container. P2 §4.3.1 defines it as an additional one, and CIR 2026/248 Annex I requires public bodies to accept it. Its note: implementations "can support the same levels defined for baseline containers".

| Item | Rule | Source |
| --- | --- | --- |
| Extension | `.asice` | P2 §4.3.1 (a) via P1 §4.4.4.1 (1a) |
| `mimetype` | optional; if present, `application/vnd.etsi.asic-e+zip` | P1 §4.4.4.2 (1) |
| `META-INF/ASiCManifest*.xml` | ≥ 1, each with one `asic:ASiCManifest` | P1 §4.4.4.2 (2), §A.4; T3 `ASiC-E/ACAdES/1` |
| Signature file | For each `ASiCManifest`, one `META-INF/*signature*.p7s` with one CAdES object of one or more **detached** signatures **over the `ASiCManifest` file** | P1 §4.4.4.2 (3a), §A.4.2 |
| Long term | Shall support `ASiCArchiveManifest` | P2 §4.3.1 (b); out of scope (map) |

A container may mix CAdES signatures and time-stamp tokens, each over its own `ASiCManifest` and set of files (P1 §4.4.4.2 note 1; P2 Annex C).

### `ASiCManifest` (P1 §A.4, schema)

Namespace `http://uri.etsi.org/02918/v1.2.1#`, inherited from TS 102 918. In order:

| Element | Number | Rules |
| --- | --- | --- |
| `SigReference` | 1 | `@URI` required: the signature or time assertion file. `@MimeType` optional: its media type (P2 Annex C: `application/x-pkcs7-signature`, `application/vnd.etsi.timestamp-token`) |
| `DataObjectReference` | ≥ 1, one per file | `@URI` required; `@MimeType` optional, but §A.4.1 (3) says the manifest "shall allow" it; `@Rootfile` optional, meaningful in `ASiCArchiveManifest`; `ds:DigestMethod` and `ds:DigestValue` over the file's bytes |
| `ASiCManifestExtensions` | 0 or 1 | `Extension` elements with a required `@Critical` |

MD5 shall not be used (P1 §5.2.1). Validators check each `DataObjectReference` digest and raise an error on a mismatch (P1 §4.4.4.2 (d)).

*Inference*: the CAdES signature signs the `ASiCManifest` file's exact bytes, so that file can never be rewritten, not even reformatted.

## 5. Containers that hold only a time stamp

Time-assertion containers have no level: P1 §5.1 defines levels for signature containers only.

| | ASiC-S (F-44) | ASiC-E (F-45) |
| --- | --- | --- |
| Defined in | P2 §4.2.1 over P1 §4.3 | P2 §4.3.2 over P1 §4.4.4 |
| Extension | `.asics` (P2 §4.2.1 (a)) | `.asice` (P2 §4.3.2 (a)) |
| `mimetype` | optional, `asic-s+zip` | optional, `asic-e+zip` |
| Token | `META-INF/timestamp.tst` over the data object | `META-INF/*timestamp*.tst`, one per `ASiCManifest`, over the `ASiCManifest` file |
| Other `META-INF` files | Only `ASiCArchiveManifest` and its tokens, and revocation data for extended signatures (P2 §4.2.1 (b)) | Other `ASiCManifest` files with their signatures or tokens |
| Long term | `ASiCArchiveManifest` (P1 §4.3.4 (2), §A.7): out of scope | Same (P2 §4.3.2 (b)): out of scope |
| Cases | T3 `ASiC-S/T1`, `ASiC-S/TN/1` | T3 `ASiC-E/ATA/1`, `/2` |

The token "can be profiled" by EN 319 422 (P1 §4.1.2). P1 Annex A.2 points to `application/vnd.etsi.timestamp-token` in EN 319 422.

**An ASiC-S with a time stamp cannot take a signature**: `META-INF` holds only one of the files of §4.3.3.2 (4). An ASiC-E with CAdES can take a new `ASiCManifest` with a token next to the signed ones.

## 6. What older containers carry and rades does not create

These come from TS 102 918 V1.3.1 (2013) and its profile TS 103 174 V2.2.1, which CIR 2026/248 Annex II keeps legally accepted for signatures created before 2028-02-23, or from what the building blocks of P1 allow and baseline does not.

| Found in foreign containers | Allowed by | Current baseline |
| --- | --- | --- |
| ASiC-S `mimetype` with the data object's media type | TS 102 918 §5.2.1 (2); P1 §4.3.3.1 (1b) literally | Ambiguous (§1) |
| `.zip`, `.scs`, `.sce` extensions | TS 102 918; P1 building blocks | `.asics` / `.asice` shall |
| Compression other than stored and deflate; names not in UTF-8 (CP437) | TS 102 918 sets neither rule | Forbidden via §4.2 and ISO/IEC 21320-1 |
| ASiC-S with extra `META-INF` files | P1 §4.3.3.2 (5) | Forbidden, Tables 3 (b), 4 (c) |
| XAdES reference to the data object with no `URI` | P1 §4.3.3.2 (4c) | Forbidden, Table 4 (b) |
| ASiC-E signature files rooted in ODF, OCF, other elements or a bare `ds:Signature` | P1 §4.4.3.2 (3b–e) | `asic:XAdESSignatures` only |
| ASiC-E with XAdES and no `manifest.xml` | TS 102 918 §6.2.2 (4b) ("if present"); TS 103 174 Table 15 already required it | Shall be present |
| XAdES reaching data objects through `ds:Manifest` | P1 §4.4.3.2 (2) | Explicit references, Table 5 (c) |
| ASiC-E with CAdES signed by TS 101 733 signatures | TS 102 918 §6.3.2 (4a) | CAdES of EN 319 122-1 or -2 |
| `META-INF/signatures.p7s` in ASiC-S | Examples in P1 B.1.1, B.1.3 and TS 102 918 B.1 | `signature.p7s` |
| Extended signatures (CAdES-E-*, XAdES-E-*) | P1 building blocks; P2; T3 §5.3–5.4 | Baseline signatures only (P1 §5.1) |
| Evidence records, `ASiCEvidenceRecordManifest` | P1 §4.3.3.2 (4d, 4e), §4.4.3.2 (4) | Out of scope (map) |

## 7. Adding a signature (O-06) and augmenting to B-T (O-11)

P1 §4.1.2: ASiC-S "allows to add at a later time additional signatures signing the aforementioned file object". In ASiC-E, "it is possible to add signature files, time assertion files and data files … without invalidating previously applied signatures or time assertions. Later signatures can also sign signatures applied previously". P1 §4.4.1: a container "can be designed to prevent any further modification" or to allow additions.

| Operation | What changes | What stays byte for byte |
| --- | --- | --- |
| Co-sign an ASiC-S with CAdES | `signature.p7s`: a new `SignerInfo` in the same `SignedData` (it is the only signature file allowed) | The data object, `mimetype`, the earlier `SignerInfo` |
| Co-sign an ASiC-S with XAdES | `signatures.xml`: a new `ds:Signature` child of the root | The data object, `mimetype`, every earlier `ds:Signature` |
| Sign an ASiC-E with XAdES again | A new `META-INF/*signatures*.xml` file, or a new `ds:Signature` in an existing one | Data objects, `mimetype`, `manifest.xml`, the other signature files |
| Sign an ASiC-E with CAdES again | A new `ASiCManifest*.xml` and a new `*signature*.p7s`, names free of collisions | Every earlier `ASiCManifest` and `.p7s`, data objects, `mimetype` |
| Add a data object to an ASiC-E with XAdES | The object and its `manifest.xml` entry (ODF §3.2 requires one) | The other data objects and the signature files |
| B-B → B-T, CAdES | The `.p7s` holding the signer: a `signature-time-stamp` in its unsigned attributes | The data objects, every `ASiCManifest` (signed), the other signers and files |
| B-B → B-T, XAdES | The signature file holding the signer: a `SignatureTimeStamp` in its unsigned properties | The data objects, `manifest.xml`, the other `ds:Signature` and files |

Facts and inferences that bound these operations:

- **The level of a container is the lowest level among its signatures** (P1 §5.1). Time-stamping one of two signers leaves the container at B-B.
- A co-signature in ASiC-S XAdES has to reference the same single data object (Table 4 (b)); so does each `SignerInfo` in ASiC-S CAdES (§4.3.3.2 (4b)).
- *Inference*: a new `ds:Signature` sibling changes no earlier signature's `SignedInfo`, `SignedProperties` or `SignatureValue` under either canonicalization, as long as the root and its declarations are left alone. A signature that referenced the whole signature file would break; rades should check for one.
- *Inference*: once a signature covers `manifest.xml`, adding a data object breaks it, because the manifest must list every file outside `META-INF`. Adding a signature file does not, because files under `META-INF/` need no entry (ODF §3.2).
- *Inference*: in ASiC-E with CAdES nothing is ever rewritten except a `.p7s` when it is augmented. Every addition is a new pair of files.
- No ETSI case asks for augmentation to B-T: T2 §7 augments B-T containers to B-LTA only, as TS 119 124-2 and TS 119 134-2 do.

## 8. Interoperability cases (T2 and T3)

T2 builds its signature cases from the CAdES and XAdES suites, already sorted in [`cades-bb-matrix.md`](../cades-bb-matrix.md) and [`xades-bb-matrix.md`](../xades-bb-matrix.md). TS 119 134-2 was read again to count the data objects of each XAdES case.

### T2: baseline containers

| Case | What | Verdict |
| --- | --- | --- |
| `ASiC-S/BCS/1`–`/5` | ZIP per ISO/IEC 21320-1 and extractable, `.asics`, `mimetype`, one signature file, one data object | In |
| `ASiC-S/CBB` | `CAdES/BB/1`–`/9` in an ASiC-S | In, except `BB/2` (certified attribute) and `BB/9` (SHA-1 and `signing-certificate` v1), excluded as in CAdES |
| `ASiC-S/CBT` | `CAdES/BT/1`–`/3` | In |
| `ASiC-S/XBB` | `XAdES/BB/*` **signing one data object**: `/1`, `/5`, `/6`, `/7`, `/8`, `/9`, `/10`, `/14`–`/17`. T2 excludes the two-object ones (`/2`–`/4`, `/11`–`/13`) | In, except `/6`, `/8`, `/9` (attribute certificates, signed assertions), excluded as in XAdES |
| `ASiC-S/XBT` | `XAdES/BT/1`, `/3` (the one-object cases) | In |
| `ASiC-E/BCS/1`–`/5` | As in ASiC-S, `.asice`, `*signatures*.xml`, ≥ 1 file outside `META-INF` | In |
| `ASiC-E/BSC/X1`–`/X4` | Signature files conformant, referenced objects present, `manifest.xml` present and conformant, media types coherent. Repeated with one signature file and with several | In |
| `ASiC-E/XBB` | All `XAdES/BB/*`, with signatures over one file and over two | In, except `/6`, `/8`, `/9`; `/13` with a claimed role, as in XAdES |
| `ASiC-E/XBT` | All `XAdES/BT/*` | In; `/4` with a claimed role |
| `*/CBLT`, `*/CBLTA`, `*/XBLT`, `*/XBLTA`, §7 augmentation | B-LT, B-LTA, B-T → B-LTA | Excluded: M14, M15 |
| `*/CBBN`, `*/CBTN`, `*/XBBN`, `*/XBTN`, `*/…BLTAN` | Negative: containers with signatures that fail | Excluded from creation: validating is M13. Tampered copies of our own containers go in the tests |

T2 has several editorial slips that change nothing here: Table 5 sends XAdES negatives to TS 119 124-2, Table 8 names `ASiC-S/XBB` inside `ASiC-E/XBB`, and `ASiC-S/XBLT` builds on `XAdES/BB/*`.

### T3: additional containers

| Case | What | Verdict |
| --- | --- | --- |
| `ASiC-S/CS/1`–`/5` | The structure of any ASiC-S, the time-stamp one included | In for the time-stamp form |
| `ASiC-S/CAdES-E-*`, `ASiC-S/XAdES-E-*` and their negatives, `ASiC-S/XAdES-N` | Extended signatures | Excluded: rades creates baseline only; extended forms are M18 |
| `ASiC-S/T1` | `timestamp.tst` verifies on the data object | In; the ER branches excluded (map) |
| `ASiC-S/TN/1` | Data object changed after the token | Excluded from creation (M13); a tampered copy goes in the tests |
| `ASiC-S/TL/1`–`/4`, `TC/ASiC-S/STV/LTN/1` | `ASiCArchiveManifest` | Excluded (map) |
| `ASiC-E/CS/1`–`/4` | The structure of any ASiC-E | In |
| `ASiC-E/XAdES-CSC/1` | Signature files per P1 §4.4.3.2 (3) | In |
| `ASiC-E/XAdES-CSC/2`, `/3` | `ASiCEvidenceRecordManifest` | Excluded (map) |
| `ASiC-E/XAdES-CSC/4` | `container.xml` or `manifest.xml` conformant | In for `manifest.xml`; rades writes no `container.xml` |
| §6.3.2 | Extended XAdES in ASiC-E, signing `manifest.xml` | Excluded (extended) |
| `ASiC-E/ACAdES/1` | One `ASiCManifest` per `*signature*.p7s`, conformant, pointing at it | In |
| `ASiC-E/ACAdES/2` | The `.p7s` applies to its `ASiCManifest`, repeated over the extended CAdES cases of §5.3 | In with `CAdES/BB` and `CAdES/BT` instead of the extended cases (substitution to note) |
| `ASiC-E/ACAdES/3`, `ASiC-E/ATA/3`, `/4` | Evidence records | Excluded (map) |
| `ASiC-E/ATA/1`, `/2` | One `ASiCManifest` per `*timestamp*.tst`, the token applies to it | In |

## Recommendation

1. **One container module for both formats**, with three creation forms: ASiC-S (CAdES, XAdES or a time stamp), ASiC-E with XAdES, and ASiC-E with CAdES or time stamps. Mixing XAdES signature files and `ASiCManifest` files in one container is not created: P1 defines them as separate types, and T3 `ASiC-E/CS/4` checks one or the other.
2. **Write only baseline**: extension hint `.asics` / `.asice`; signature files `META-INF/signature.p7s`, `META-INF/signatures.xml`, `META-INF/timestamp.tst`; root `asic:XAdESSignatures`; explicit references; nothing else in an ASiC-S's `META-INF`. The forms of §6 are read, not created.
3. **Always write `mimetype`**: first, stored, no extra field, no data descriptor, value `application/vnd.etsi.asic-s+zip` or `application/vnd.etsi.asic-e+zip`, never the data object's type. It is optional, but the Annex B examples and the magic-number purpose point to the ETSI types, and the literal ASiC-S rule is self-contradictory.
4. **ZIP written**: stored or deflate, UTF-8 names with bit 11 set, no encryption, one volume, no archive comment, every size in the local header. ZIP64 waits for the full text of ISO/IEC 21320-1 and for #351.
5. **References**: relative, without a leading `/`, percent-encoded per RFC 3986. A name with `..`, a scheme or an absolute path is refused when creating and reported when reading (P1 §A.6).
6. **ASiC-E with XAdES writes `manifest.xml`** with the `/` entry and one entry per data object, each with the same media type as its `DataObjectFormat`. Signatures do not sign it by default, so data objects can still be added. Signing it is an option that makes the container closed.
7. **XAdES inside a container is detached, with exclusive C14N** everywhere: `SignedInfo`, the `SignedProperties` reference and the time stamps. That keeps the root's declarations out of every digest (P1 §4.3.3.2 (4c)), and it is already the XAdES default (#236).
8. **ASiC-E with CAdES**: one `ASiCManifest` per signature or token, with `MimeType` on `SigReference` and on every `DataObjectReference`. CAdES detached, signing the manifest's exact bytes. Additions are always new pairs, named so they never collide.
9. **Operations as in §7**: co-signing ASiC-S goes inside the only signature file; signing ASiC-E again adds a file; B-T adds one unsigned attribute or property to one signer. Everything else is copied byte for byte (map). Adding a data object is refused when a signature covers `manifest.xml`, and so is adding a signature to an ASiC-S that holds a time stamp.
10. **Tests**: the cases marked In in §8; the exclusions by name; `XAdES/BB/13`, `XAdES/BT/4` and `ASiC-E/ACAdES/2` with their substitutions noted. Plus our own cases for what no ETSI case covers: augmentation to B-T in every form, co-signing in every form, and a tampered copy of each new structure (`ASiCManifest`, `manifest.xml`, `mimetype`).

### Alternatives rejected

| Alternative | Why not |
| --- | --- |
| The data object's media type in an ASiC-S `mimetype` | The text contradicts itself, and the examples use the ETSI type |
| Leave `mimetype` out | Allowed, but loses identification by magic number, and ODF ties the manifest's `/` entry to it |
| Create the `.zip`, `.scs` or `.sce` variants | Not baseline |
| ODF, OCF or bare `ds:Signature` roots in ASiC-E | Not baseline (Table 5) |
| An implied reference in ASiC-S XAdES | Forbidden at baseline (Table 4 (b)) |
| Reach the data objects through a `ds:Manifest` in ASiC-E | Baseline asks for explicit references in `SignedInfo` |
| Sign `manifest.xml` by default | Not required at baseline, and it blocks adding data objects (§7). It stays an option |
| Inclusive C14N in container signatures | The root's namespace declarations would enter every digest |
| One signature file per signature in ASiC-S | Forbidden: `META-INF` holds exactly one file |
| Rewrite an `ASiCManifest` to add a file | It breaks the signature over it; a new manifest does the job |
| ASiC-E with CAdES and XAdES mixed | Neither P1 nor T3 defines it |
| ZIP64 always | Unneeded below 4 GiB and 65 535 entries, and its standing under ISO/IEC 21320-1 is unverified |

### For the maintainer

- **ASiC-S `mimetype` value**: the recommendation reads §4.3.3.1 by its examples, not its letter. The conformance checker and DSS (#354) should confirm.
- **`manifest.xml` signed or not by default**: nothing in P1 or T2 decides it. Open breaks less and closed protects more, the same trade-off as the enveloped XAdES form.
- **Foreign ASiC-S with extra `META-INF` files**: copying them leaves a non-baseline container non-baseline. Whether to refuse adding a signature to it belongs to the "what to check before adding" item of the map.
- **ZIP64 and data descriptors when reading**: what rades must accept depends on the ISO/IEC 21320-1 text, and on what DSS's files carry (#354).

### UNVERIFIED

- The full text of ISO/IEC 21320-1 (behind ISO's licence click-through): ZIP64, data descriptors, and any rule on file names beyond UTF-8. The restrictions listed in §1 beyond P1 come from Wikipedia.
- How DSS and the ETSI conformance checker treat each point above: #354 and the trial (#352).
- The ODF 1.2 Part 3 passages were read through a summarizing fetch, not quoted from the PDF.

## Sources

- [EN 319 162-1 V1.1.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31916201/01.01.01_60/en_31916201v010101p.pdf) and [its schema](https://www.etsi.org/deliver/etsi_en/319100_319199/31916201/01.01.01_60/en_31916201v010101p0.zip); [EN 319 162-2 V1.1.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31916202/01.01.01_60/en_31916202v010101p.pdf). The `deliver` folders hold no later version.
- [TS 119 164-2 V2.1.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11916402/02.01.01_60/ts_11916402v020101p.pdf) and [TS 119 164-3 V1.1.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11916403/01.01.01_60/ts_11916403v010101p.pdf)
- [TS 119 134-2 V1.1.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11913402/01.01.01_60/ts_11913402v010101p.pdf), for the number of data objects in each case
- [TS 102 918 V1.3.1](https://www.etsi.org/deliver/etsi_ts/102900_102999/102918/01.03.01_60/ts_102918v010301p.pdf) and [TS 103 174 V2.2.1](https://www.etsi.org/deliver/etsi_ts/103100_103199/103174/02.02.01_60/ts_103174v020201p.pdf)
- ISO/IEC 21320-1:2015: [preview](https://www.vde-verlag.de/iec-normen/preview-pdf/info_isoiec21320-1%7Bed1.0%7Den.pdf) (scope and references) and [Wikipedia, "ZIP (file format)"](https://en.wikipedia.org/wiki/ZIP_(file_format)) (restrictions; secondary)
- [APPNOTE 6.3.3](https://www.loc.gov/preservation/digital/formats/digformatspecs/APPNOTE%2820120901%29_Version_6.3.3.txt), general purpose bits 3 and 11
- [OpenDocument 1.2 Part 3](https://docs.oasis-open.org/office/v1.2/os/OpenDocument-v1.2-os-part3.html), §2.2, §3.2, §3.3, §3.7, §4.8
- CIR 2026/248, as recorded in [the standards inventory](ades-standards-inventory.md); not read again
