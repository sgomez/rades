# DSS's ASiC cases and files: coverage and ZIP constructs

Resolves [#354](https://github.com/sgomez/rades/issues/354), for the map [#348](https://github.com/sgomez/rades/issues/348). Measured 2026-12-18 on a checkout of DSS at tag 6.5.1, the version the oracles use.

DSS is LGPL and its files may hold real certificates, so this note has totals, reasons and cases in our own words only. Its files are not named here.

## Method

- **Corpus**: every tracked file under `src/test` of `dss-asic-common`, `dss-asic-cades` and `dss-asic-xades` that is not Java: 232 files. 187 start with a ZIP local header, **167 distinct** by SHA-256. Every figure counts distinct ZIP files unless it says otherwise.
- **ZIP parser**: a throwaway script that follows the central directory, reads each local header it points at, compares both, inflates every entry and checks its CRC-32 and size. It also looks for bytes no entry covers and for more than one end-of-central-directory record.
- **Signature files**: every `META-INF/` entry, extracted and deduplicated, then opened with `rades::cades::decode` and `rades::xades::Document::open` in a throwaway test that was not committed. Levels come from the unsigned attributes and properties rades lists.
- **Cases**: the 753 Java files, sorted by package, class name, the levels and container types they name, and the errors they expect; doubtful ones read by hand. A file with several cases counts once, by its main purpose.
- **Behaviour** read in `src/main`: `SecureContainerHandler` (how DSS reads and writes a ZIP) and the error messages the tests expect.

## Containers by form

The form is the one the `mimetype` entry declares. Without one, the files under `META-INF/` decide.

| Form | CAdES | XAdES | Time stamp only | Evidence record only | Unsigned | Total |
| --- | --- | --- | --- | --- | --- | --- |
| ASiC-S | 7 | 15 | 0 | 10 | | 32 |
| ASiC-E | 40 | 36 | 3 | 17 | | 96 |
| No `mimetype` | | 1 | 1 | 15 | | 17 |
| Another `mimetype` (`text/plain`, two national forms) | 1 | 2 | | | | 3 |
| OpenDocument | | 9 | | | 6 | 15 |
| Plain ZIP, a data object | | | | | 4 | 4 |

- **106 containers are signed or time-stamped ASiC**. 24 of them also hold an evidence record and 12, all ASiC-E with CAdES, an `ASiCArchiveManifest`; no container has both. **70 have neither**: the ones B-B and B-T must read.
- **Time stamp only**: 4 ASiC-E with an `ASiCManifest` and its token, one of them without `mimetype`. No ASiC-S file holds only `timestamp.tst`: DSS's ASiC-S time stamp cases build theirs at run time.
- **Data objects**: ASiC-S holds one in 28 of 32 and two in 4, against the standard's one. ASiC-E holds 1 (47), 2 (22), 3 or more (26) and none (1, on purpose).
- **A ZIP as data object**: 5 signed ASiC-S have a ZIP as their single data object, the package DSS builds when given several files, and 22 signed ASiC-E have one among their data objects, 2 of them OpenDocument files. None is itself an ASiC container.
- **OpenDocument**: XAdES in `META-INF/documentsignatures.xml` under an ODF `manifest.xml`. Not ASiC.
- **Damaged**: 2 more files with ASiC extensions start with garbage over the first local header's signature; their central directory is intact. DSS's tests expect it not to recognize them.

## ZIP constructs

Over the 148 ASiC containers (any form but OpenDocument and plain ZIP), and over the 70 that B-B and B-T read.

| Construct | Of 148 | Of 70 | Notes |
| --- | --- | --- | --- |
| Deflate | 148 | 70 | only methods 0 and 8 appear; every container has a deflated entry |
| Data descriptor | 101 | 60 | always on deflated entries, never on stored ones |
| ZIP64 extra field | 15 | 0 | sizes `0xFFFFFFFF` in the local header, real sizes in field `0x0001`; all evidence-record containers; no ZIP64 end record |
| Other extra fields | 94 | 33 | NTFS times (`0x000A`) in the central directory in 92; Info-ZIP `0x5455` and `0x7875` in 2 |
| Archive comment | 9 | 5 | 7 are `mimetype=` and the media type, one with a trailing newline; 2 name the producing library |
| Entry comments | 9 | 9 | |
| Encryption, several disks, other methods | 0 | 0 | |
| Bytes no entry covers, overlaps, local and central header disagreeing | 0 | 0 | |
| UTF-8 flag | 114 | 64 | |
| Non-ASCII name without the flag | 1 | 1 | an extra data object no manifest lists, in code page 437 |
| Directory entries | 13 | 5 | `META-INF/` and data folders |
| Folders in data object names | 2 | 2 | |
| A folder under `META-INF/` | 1 | 1 | a national form with `META-INF/signatures/` |
| Spaces in names | 2 | 2 | |
| Duplicate names, also ignoring case | 0 | 0 | |
| Absolute names, `..`, backslashes | 0 | 0 | |
| Entries | median 4, max 10 | median 4, max 10 | |

Outside the 148, one OpenDocument file has an archive comment that holds a false end record: it ends at the end of the file too, but points at no central directory.

### `mimetype`

| `mimetype` entry | Of 148 | Of 70 |
| --- | --- | --- |
| First and stored | 25 | 19 |
| Not first, stored | 93 | 41 |
| First, deflated | 5 | 3 |
| Not first, deflated | 8 | 3 |
| Absent | 17 | 2 |

In most of DSS's files `mimetype` comes after other entries, last in 25. DSS reads them all; it writes `mimetype` first and stored, and a test checks it has no extra field. One container has `\r\n` after the media type, one deflated `mimetype` has an extra field, and 3 declare a media type that is not ASiC's.

DSS reads with `java.util.zip.ZipFile`, and with `ZipInputStream` over the local headers when that fails, so it trusts local headers on a damaged file. It caps a container at 1000 entries and, past 1 MB, a compression ratio of 100. Its writer deflates with data descriptors and stores `mimetype` with its CRC up front.

## Signature files

| Kind | Entries | Distinct | Opened by rades |
| --- | --- | --- | --- |
| CAdES `signature*.p7s` | 51 | 34 | **34** |
| XAdES `*signatures*.xml` | 71 | 51 (9 OpenDocument) | **51** |
| Time stamp tokens `*.tst` | 19 | 14 | **14**, as CMS `SignedData` over `TSTInfo` |
| `ASiCManifest`, `ASiCArchiveManifest` | 63 | 42 | 41 well formed; one damaged on purpose |
| ODF `manifest.xml` | 51 | 31 | |
| Evidence records | 124 | 62 | out of scope |

**CAdES.** 35 signers in 34 files, one file with two. 32 files are detached and 2 encapsulate the content. By level: B 13, T 17, LT 1, LTA 4. 9 have a content time stamp, 1 a countersignature, 2 an embedded evidence record (`id-aa-er-external`). RSA with SHA-256 in 32, bare `rsaEncryption` in 2, ECDSA with SHA-256 in 1.

**XAdES in ASiC.** 43 signatures in 42 files: 37 roots are `asic:XAdESSignatures`, 5 a bare `ds:Signature` (old national forms) and one file has no signature. All 1.3.2; 13 with v1 properties. By level: B 14, B with certificate or revocation values but no time stamp 10, LT 13, LTA 6, and **no B-T**: every time-stamped one also has validation data. 11 have a content time stamp and 2 a countersignature. Exclusive C14N in 35, C14N 1.1 in 8. The 9 OpenDocument files add 11 signatures, mostly inclusive C14N 1.0.

**Manifests.** Every `ASiCManifest` uses the v1.2.1 namespace and SHA-256. None marks a `Rootfile`. 3 leave out `MimeType` on some `DataObjectReference`. `SigReference` names a CMS signature in 25 and a time stamp token in 15.

## Creation cases

| Reason | Signing | Time stamp | Augmentation | Merging | Other | Total |
| --- | --- | --- | --- | --- | --- | --- |
| **In scope, B-B or B-T** | **111** | **11** | **34** | **42** | 0 | **198** |
| B-LT and B-LTA | 71 | 4 | 61 | 7 | 0 | 143 |
| Evidence records and preservation | 12 | 0 | 4 | 0 | 134 | 150 |
| DSS internals: base classes, parameter reuse, identifiers, file name factories, extractors, parallel signing, pretty printing | 49 | 1 | 16 | 10 | 29 | 105 |
| Validation: trust, revocation, expired or self-signed certificates, and the reading tests | 11 | 0 | 20 | 0 | 73 | 104 |
| OpenDocument | 31 | 0 | 22 | 0 | 0 | 53 |
| Total | 285 | 16 | 157 | 59 | 236 | 753 |

The 198 split evenly: CAdES 106 (ASiC-E 57, ASiC-S 49) and XAdES 92 (ASiC-E 45, ASiC-S 46), plus one XAdES time stamp case. Several constructs of B-B are tested only at LTA: `mimetype` first, stored and without extra field, a data object with a non-ASCII name, and a ZIP data object whose names are in a legacy code page. Our cases take them at B-B.

### In scope

- **Packaging**: ASiC-S over one file; ASiC-S over several, which DSS zips into one data object whose name must end in `.zip`; ASiC-E over one or several; an ODF file or a ZIP as data object; files with no name, which DSS names; special characters in names.
- **Refused at creation**: a data object given only by its digest; a signature or manifest file name outside the standard's patterns; a container of the other form or the other signature format; signing an ASiC-S that already holds a time stamp; time-stamping an ASiC-S that holds a signature, or any container with XAdES.
- **Several signatures**: two to four in a row, on one or several files, a second one where the data object's media type changed. ASiC-S keeps one signature file, which gains a signer or a `ds:Signature`; ASiC-E adds a signature file, and for CAdES its own `ASiCManifest`.
- **Countersignatures**: one, two, nested, one after another, inside the signature file. A container with no signature must fail.
- **Properties**: signature policy and its store, SHA-512, inclusive C14N, signed `ds:KeyInfo`, special characters in a reference URI, a content time stamp over several files, a CAdES signature that encapsulates its content inside ASiC.
- **Time stamp containers**: over one or several files, over a signed ASiC-E, with a custom token name.
- **B-T**: signing at T, several signature time stamps; augmentation from B and from T, a failing TSA, levels that cannot be reached, a file that is not a container, a container of the other form, and one with no type given, which DSS detects.
- **Merging**: DSS joins containers over the same data objects. Its errors are the checks before adding a signature file (O-06): the same name with different content, different `mimetype`, ASiC-S data objects with different names, a signature file name taken by another manifest, repeated signature identifiers.
- **ZIP comment**: `mimetype=` plus the media type, written on request.

### Out of scope

The rows above, plus three facts from the files: no case creates ZIP64, data descriptors on stored entries or an entry comment; DSS caps entries and compression ratio when reading; and DSS reads with streaming over local headers, a fallback rades does not need.

## Recommendation

### ZIP reader

1. **Follow the central directory**, found from the end: the last end record whose comment reaches the end of the file and whose central directory ends where the record starts. That opens the file with a false record in its comment.
2. **Stored and deflate.** Any other method, encryption or a second disk is an error that names it.
3. **Data descriptors**, with or without their signature; sizes and CRC come from the central directory.
4. **ZIP64 extra fields** for sizes and offsets in local and central headers, and the ZIP64 end records. Only evidence-record containers use them here, but a large data object needs them and the cost is small.
5. **Extra fields and comments** are kept as read, never interpreted. The archive comment is returned raw.
6. **Names** are bytes: UTF-8 with the flag; without it, code page 437 as APPNOTE says. No Unicode normalization when matching a manifest URI.
7. **Errors, never repaired**: a local header that disagrees with its central entry (name, method, CRC, sizes), bytes before, between or after entries that no entry covers, overlapping entries, a CRC or size that does not match, a damaged signature. None of DSS's ZIP files has them; the 2 damaged files fail on the first local header, and DSS rejects them too.
8. **Limits** on entries, total inflated size and compression ratio, as DSS has.

This opens all 167 ZIP files, the 106 signed or time-stamped containers among them, and refuses the 2 damaged ones.

### Container reading

- `mimetype` first and stored is what rades creates. Read it anywhere, deflated, with an extra field or absent, and report each as a deviation: 123 of the 148 containers do not have it first and stored.
- Trailing whitespace after the media type is a deviation, not another type.
- A name that escapes (`/`, `..`, `\`) or repeats, ignoring case, is an error. None in the corpus; it is how a container shows a reader one file and a validator another.
- Directory entries and folders in data object names are ordinary.
- An ASiC-S with more than one data object, or a container whose media type is not ASiC's, is read and reported, never silently taken for the other form.
- **A ZIP as the single data object of an ASiC-S is an ordinary data object**: rades signs and reads its bytes and does not open it. Listing its contents can wait for M13. This answers the map's open question.
- A bare `ds:Signature` root in the XAdES signature file is read, with its signatures listed; rades creates only `asic:XAdESSignatures`.

### Creation

- `mimetype` first, stored, no extra field, no data descriptor; every other entry deflated, sizes in the local header, so no data descriptors; no comments; UTF-8 names with the flag; ZIP64 only when a size needs it.
- The archive comment `mimetype=…` is not written: EN 319 162-1 allows it and nothing in DSS needs it.
- On rewriting a foreign container, `mimetype` is written again first and stored, from the bytes it held. No signature covers it. Every other entry is copied byte for byte, as the map decided.
- The checks of DSS's merging are the ones to make before adding a signature file (O-06), each with its own error.

### Our own cases

Built from `tests/pki`, crossing these axes instead of copying DSS's list:

1. Form by signature format by number of data objects, at B-B and B-T, and time stamp only over one and several files.
2. Sequences: co-sign, countersign, time-stamp and augment to T, on containers of ours and on foreign forms (`mimetype` last, deflated, absent; data descriptors; ZIP64; comments; extra fields), checking that foreign entries keep their bytes.
3. A data object per difficult name: non-ASCII with and without the flag, spaces, folders, a ZIP, an empty file.
4. One bad file per reason: each error of the reader, an escaping name, a repeated name, a false end record, a ZIP bomb.

For the trial, DSS's files are read from the checkout. The numbers to beat are 167 ZIP files opened and 99 signature files and tokens decoded.

### Alternatives rejected

| Alternative | Why not |
| --- | --- |
| Refuse `mimetype` not first or not stored | rejects 123 of DSS's 148 containers, 51 of the 70 at B-B and B-T |
| Read local headers in sequence, as a stream | the central directory is the archive's index; a stream can see entries it does not list, which is how two readers end up showing different content |
| Take the first end record found from the end | fails the file with a false record in its comment |
| No ZIP64 | 15 files here, and any data object over 4 GB |
| Repair damaged containers | gains 2 files DSS rejects too |
| Write data descriptors, as DSS does | needless: rades has every entry in hand before writing it |
| Write the `mimetype=` comment | optional, and a comment is one more thing to keep in step |
| Open a ZIP data object | 5 files; its contents are not what the signature covers |
| Create the bare `ds:Signature` root or the national forms | not in EN 319 162-1 |
| Recreate DSS's cases one by one | 198 cases repeat a few shapes by form and format; none crosses a foreign ZIP construct with an operation |

## Left for the maintainer

- **OpenDocument**: AutoFirma signs ODF and DSS has 53 cases and 15 files of it, but it is not ASiC. In or out of the map?
- **Names without the UTF-8 flag**: code page 437 is what APPNOTE says; the one name here was written in another code page. Decode as 437, or keep the raw bytes and refuse to match them?
- **Creating ASiC-S over several files** by zipping them first, as DSS does: support it, or leave the packaging to the caller?

## Sources

- DSS 6.5.1, `dss-asic-common`, `dss-asic-cades` and `dss-asic-xades`, `src/test` and `src/main` (`SecureContainerHandler`, `ASiCParameters`, the container extractors and mergers). The OID of the embedded evidence record from `dss-spi`'s `OID`.
- EN 319 162-1 A.1 on `mimetype`, as DSS's writer quotes it; the forms and file names of EN 319 162-1 and -2 through [the standards inventory](ades-standards-inventory.md) (B-32, B-33, F-40 to F-45, O-06).
- PKWARE's APPNOTE.TXT for the ZIP structures, the UTF-8 flag (4.4.4) and code page 437 (Appendix D).
