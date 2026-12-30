# What validating ASiC-E with CAdES requires

Research for [#584](https://github.com/sgomez/rades/issues/584), 2026-12-30. Validation only; `ASiCArchiveManifest` belongs to B-LTA. Sources, read in full text: EN 319 162-1 V1.1.1 (P1) with its XML schema, EN 319 162-2 V1.1.1 (P2), TS 119 164-2 V2.1.1, TS 119 164-3 V1.1.1 and TS 119 164-5 V1.1.1; links at the end.

## In brief

- The CAdES signature covers the `ASiCManifest`, and the manifest covers the data objects by digest. Validating needs both steps and the `SigReference` that joins them.
- rades opens all 41 containers of this form in DSS's checkout and decodes their 44 signatures. It validates none: `validate` hands CAdES no signed data in an ASiC-E, so every signature gets `SignedDataNotFound`.
- What is missing is small: read the manifest strictly, validate the signature over its bytes, check each digest. The inner CAdES validation is done.
- TS 119 164-2 has no case for this form. They are in TS 119 164-3, table 10.

## What the standard requires

P2 §4.3.1 takes all of P1 §4.4, restricted to the `.asice` extension and one `*signature*.p7s` for each manifest. It must also support P1 §4.4.5 item 2, long-term availability, which is out of scope here. Its note lets the form have the same levels as the baseline ones.

| Topic | Requirement | Source |
| --- | --- | --- |
| Validating a manifest | For each `META-INF/ASiCManifest*.xml`: check that it conforms to §A.4, find the file its `SigReference` names, and validate that CAdES signature (`*signature*.p7s`) or time-stamp token (`*timestamp*.tst`) against the manifest's content | P1 §4.4.4.2 |
| Digests | An error shall be raised on any mismatch between a `ds:DigestValue` and the digest of the file it references | P1 §4.4.4.2 d) |
| Content of the manifest | Exactly one `SigReference` with a `URI`, then one or more `DataObjectReference`, each with `URI`, `ds:DigestMethod` and `ds:DigestValue`; `MimeType`, `Rootfile` and extensions are optional | P1 §A.4, schema |
| One reference for each object | One `DataObjectReference` for each file object referenced | P1 §A.4.2 |
| `SigReference` | Points at the file whose signature applies to the file that holds the manifest | P1 §A.4.2 |
| `Rootfile` | `true` marks a root file as in OCF. Nothing to check in an `ASiCManifest`; it only orders the chain of `ASiCArchiveManifest` files | P1 §A.4.2, §A.7 |
| Extensions | An `Extension` has a required `Critical` attribute, but no text says what a validator does with it | P1 §A.4.2 |
| References | Relative URIs, resolved from the root and not from `META-INF/`: `document.xml` and `/document.xml` are the same file. None may point outside the container | P1 §A.6 |
| Signed objects | At least one is outside `META-INF/`; files inside it, such as an earlier signature, may be signed too | P1 §4.4.2 |
| Objects no manifest covers | Allowed: each signature applies to "all or part" of the files, and files can be added later. No requirement to report them | P1 §4.1, §4.4.1 |
| Several manifests | Allowed, one signature or time-stamp file for each, over the same or different files | P1 §4.1, §4.4.4.2 item 3 |
| Algorithms | Should follow TS 119 312. MD5 is forbidden in baseline containers, which this form is not | P1 §5.2.1 |
| Archive time stamps inside the CAdES | Do not guarantee long-term validation of the objects the manifest references | P1 §4.1, note |

The standard names no indication for these faults; the sub-indications below are DSS's and those rades already uses.

## Test cases

TS 119 164-2 covers baseline containers and says that ASiC-E has one baseline type only (§6.1, note): its ASiC-E signature and syntax cases are all XAdES, and `ASiC-E/BCS/4` asks for a `*signatures*.xml`. `ASiC-E/BCS/1`, `/2`, `/3` and `/5` (ZIP, extension, `mimetype`, a signed file) hold for this form in substance only. The [standards inventory](ades-standards-inventory.md) lists CAdES cases for ASiC-E under TS 119 164-2; there are none.

TS 119 164-3 has them:

| Case | What it asks | For the spec |
| --- | --- | --- |
| `ASiC-E/CS/1`–`/4` | ZIP, extension, `mimetype`, signature files in `META-INF/` | Opening covers it, but for the extension, which the caller sees |
| `ASiC-E/ACAdES/1` | Each `*signature*.p7s` has one `ASiCManifest` that conforms to §A.4 and names it | In |
| `ASiC-E/ACAdES/2` | The signature applies to that manifest; repeated over the extended CAdES cases, positive and negative (§5.3.1, §5.3.2) | In for the classes rades' CAdES validation reads; the long-term ones follow their milestones |
| `ASiC-E/ACAdES/3` | `ASiCEvidenceRecordManifest` | Out, as evidence records are |

TS 119 164-5 adds the reverse direction: the `SigReference` of each manifest names a file that is present (`TA/ASiC-E/ACSC/6`).

No case has a wrong digest, a missing object, an uncovered object or several manifests. rades needs its own.

## What rades does today

| Part | Today | Lacks |
| --- | --- | --- |
| `asic::Container::open` | Takes the form from `mimetype`, or infers ASiC-E from an `ASiCManifest`; gives each one as a `SignatureFile` of kind `AsicManifest` | No deviation for a manifest that cannot be read, or whose signature file is absent |
| Recognizing the name (`names::kind`) | `META-INF/asicmanifest*.xml`, any case, not in a subfolder. `ASiCArchiveManifest` and `ASiCEvidenceRecordManifest` are not signature files | Nothing |
| Reading it (`list::asic_manifest`) | The first `SigReference` and the names of the `DataObjectReference`s, wherever they are in the XML | The root element, cardinality, `DigestMethod` and `DigestValue`. A URI it cannot resolve is dropped in silence, which validation must not do |
| `DataObjectEntry::covered_by` | What the manifests list | Says what is listed, not that the digest matches |
| `validate`, CAdES in an ASiC-E | `MissingAsicManifest` if no manifest lists the file; always `SignedDataNotFound` for the content | The signed data (the manifest's bytes) and the digests |
| `validate`, time stamps in an ASiC-E | The same | The same, over the same manifest |
| `ContainerReport` | One entry for each signature or time-stamp file | What the manifest covers. `Coverage` has the right shape, but only XML signatures fill it |

Two traps:

- The lookup of a reference has to go over every file, not `data_object_entries()`: a manifest may list files of `META-INF/`. `Container` also keeps `mimetype` apart from its entries.
- A time stamp named by an `ASiCArchiveManifest` gets `MissingAsicManifest` today, which is false. It happens in 12 of the 41 containers.

## DSS's containers

DSS 6.5.1's checkout has 170 distinct ZIP files among its test resources. rades opens 152. The 18 it does not are 16 OpenDocument files, refused by design, and two damaged on purpose, whose local and central headers differ: an ASiC-S and an ASiC-E with XAdES.

**Of ASiC-E with CAdES there are 41, and rades opens all 41.** They have 44 signature files, which all decode, and 45 `ASiCManifest`s: 38 containers have one, two have two and one has three. 12 also have an `ASiCArchiveManifest` and 14 an evidence record.

`validate` gives no useful verdict on any, for the reason above. A throwaway check that did both steps, not committed, found:

| Result | Containers |
| --- | --- |
| Every manifest reads and every digest matches | 36 |
| A referenced object is missing | 2 |
| A digest does not match | 1 |
| The manifest is not XML | 1 |
| The manifest has no `DataObjectReference` | 1 |

Of the 44 signatures, 40 verify over their manifest with rades' CAdES validation and no finding but the chain and the expired certificate. The other four: two do not match their manifests (in one of the 36 above), one has no signing certificate, and one has the manifest that is not XML.

All the digests are SHA-256. No `ASiCManifest` uses `Rootfile`, an extension, a leading `/` or a `mimetype` reference; six references point into `META-INF/` and four have percent-encoding. One container has an object no manifest covers. These files do not exercise the odd cases.

## How DSS judges each fault

From its source (`ASiCManifestParser`, `ASiCManifestValidator`, `ASiCContainerWithCAdESAnalyzer`, and the format and cryptographic checks of `dss-validation`), and confirmed by validating with DSS 6.5.1 containers made for this, signed with `tests/pki`, under `oracles/dss/policy.xml`. That policy keeps DSS's default levels for all these checks.

| Fault | DSS |
| --- | --- |
| Wrong digest | `TOTAL_FAILED/HASH_FAILURE` |
| Missing object | `INDETERMINATE/SIGNED_DATA_NOT_FOUND` |
| One missing and another wrong | `TOTAL_FAILED/HASH_FAILURE` |
| No object at all outside `META-INF/` | `TOTAL_FAILED/FORMAT_FAILURE` |
| An object the signature's manifest does not list | `TOTAL_PASSED`, with a warning on that signature |
| Manifest altered after signing | `TOTAL_FAILED/HASH_FAILURE` |
| Manifest that is not XML, or has another root | `TOTAL_FAILED/FORMAT_FAILURE` |
| Manifest with no `DataObjectReference` | `TOTAL_PASSED`, with the uncovered-object warning |
| A signature file in a container with no manifest | `TOTAL_FAILED/FORMAT_FAILURE` |
| Two signature files, one named by no manifest | `INDETERMINATE/SIGNED_DATA_NOT_FOUND` for that one |
| A manifest whose signature file is missing | Silent. The other signatures keep their verdict; if there is none, the report has no signature |
| Several manifests, all sound | Each signature is judged over its own. All pass, and each warns of the objects only another manifest lists |
| Several manifests, one with a wrong digest | Only its signature fails |
| Two manifests that name the same signature | The first in the archive counts; the other is ignored |
| The same object listed twice, with different digests | `TOTAL_FAILED/HASH_FAILURE` |
| Unknown digest algorithm | `INDETERMINATE/SIGNED_DATA_NOT_FOUND` |
| SHA-1 or MD5 | `INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE` |
| `Rootfile`, or an unknown extension with `Critical="true"` | Ignored |
| A reference with a leading `/` | `INDETERMINATE/SIGNED_DATA_NOT_FOUND`, against P1 §A.6 |
| A reference outside the container | `INDETERMINATE/SIGNED_DATA_NOT_FOUND` |

## Recommendation

One slice in milestone (1), independent of chains and revocation:

1. **Read the manifest strictly, once.** A private type with the `SigReference` and, for each `DataObjectReference`, URI, digest algorithm and value. It checks the root, one `SigReference`, at least one reference and the mandatory children by hand, with no schema validation. `covered_by` uses the same reader.
2. **Pair by `SigReference` only.** A signature file is judged over the bytes of the manifest that names it. With none, it gets the `MissingAsicManifest` of today and has no signed data.
3. **Report the faults on every signature of the file**, with the findings there are:

   | Fault | Finding |
   | --- | --- |
   | Wrong digest | `HashFailure` over `Reference { uri }` |
   | Missing object, or a reference outside the container | `SignedDataNotFound` over `Reference { uri }` |
   | Altered manifest | `HashFailure` over `Content`, which CAdES gives already |
   | Manifest named but not conformant | `FormatFailure`, a new fault |
   | Two manifests naming one signature, or one object listed twice | `FormatFailure`, a new fault; every digest is still checked |
   | Unknown digest algorithm | `UnsupportedAlgorithm` |
   | SHA-1 | `WeakAlgorithm`. MD5, which rades does not compute, is `UnsupportedAlgorithm` |

4. **What is covered is a fact, not a finding** (ADR-0008): the report gives each reference of the manifest with its `DigestCheck`, as `Coverage` does for XML, and an object no manifest lists has an empty `covered_by`.
5. **A manifest whose signature file is missing is a deviation**, like `NoSignatureFile`: there is no signature to hang a finding on.
6. **`Rootfile` and extensions are ignored.**
7. **Time stamps that an `ASiCManifest` names take the same path.** P1 §4.4.4.2 puts them in the same rule, one form can mix both, and it costs a call to `judge_token`. Those an `ASiCArchiveManifest` names stop getting `MissingAsicManifest`; the manifest itself is still left to B-LTA.
8. **Tests:** containers of our own that DSS signs with `tests/pki`, one for each row of the DSS table worth pinning, in `tests/asic/foreign`, with a `#rades-verdict` line where rades differs (a leading `/`, no `DataObjectReference`, two manifests for one signature, an unknown algorithm). `just dss-asic` can check the 41 as totals.

### Rejected

- **A finding for each uncovered object**, as DSS warns: the standard allows them, and with several manifests every sound signature would have one.
- **An error when the manifest cannot be read:** one bad manifest would hide the report of every other signature. ADR-0008 keeps `Error` for unreadable signature files.
- **Validating against the XML schema:** rades has no schema engine, and the checks are few.
- **Stopping at the first bad digest:** the caller needs to know which objects are sound.
- **Reading `ASiCArchiveManifest` now**, although it has the same XML: its rules (§A.7) are those of B-LTA.
- **Refusing an unknown critical extension:** the standard gives `Critical` no meaning, and none of the 45 manifests has an extension.
- **Leaving time stamps over an `ASiCManifest` for M5b:** `validate` already reports those files, with a finding that is false.

## Not verified

- OCF §3.5.1, which defines the root file, was not read; P1 cites it for `Rootfile`.
- Whether containers of other producers use extensions, `Rootfile` or a leading `/`: only DSS's files were measured.
- The CAdES cases that `ASiC-E/ACAdES/2` repeats (TS 119 124-3) were not mapped one by one.

## Sources

- EN 319 162-1 V1.1.1: <https://www.etsi.org/deliver/etsi_en/319100_319199/31916201/01.01.01_60/en_31916201v010101p.pdf>; schema in `en_31916201v010101p0.zip` beside it, whose SHA-256 is the one §A.3 gives
- EN 319 162-2 V1.1.1: <https://www.etsi.org/deliver/etsi_en/319100_319199/31916202/01.01.01_60/en_31916202v010101p.pdf>
- TS 119 164-2 V2.1.1: <https://www.etsi.org/deliver/etsi_ts/119100_119199/11916402/02.01.01_60/ts_11916402v020101p.pdf>
- TS 119 164-3 V1.1.1: <https://www.etsi.org/deliver/etsi_ts/119100_119199/11916403/01.01.01_60/ts_11916403v010101p.pdf>
- TS 119 164-5 V1.1.1: <https://www.etsi.org/deliver/etsi_ts/119100_119199/11916405/01.01.01_60/ts_11916405v010101p.pdf>
- DSS 6.5.1: <https://github.com/esig/dss/tree/6.5.1>
