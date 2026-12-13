# What the standards require of a PDF signature at B-B and B-T

Resolves [#124](https://github.com/sgomez/rades/issues/124). Researched 2026-12-13 from the texts listed in [Sources](#sources).

**EN** is EN 319 142-1 V1.2.1, **T1** its Table 1 (§6.3) with the letter of the requirement, **ISO** is ISO 32000-1 in Adobe's free copy (PDF 32000-1:2008), **CAdES** is EN 319 122-1 V1.3.1. *Inference* marks what follows from the text but is not written in it. ISO 32000-2 and ISO 19005 (PDF/A) were not read: what depends on them is UNVERIFIED.

EN §4.1 b) keeps ISO §12.8 in force except where EN overrides it.

## 1. Signature dictionary

### Entries

| Entry | B-B and B-T | ISO | What to write |
| --- | --- | --- | --- |
| `/Type` | optional in ISO, not in T1; every case of TS 119 144-2 has it | Table 252 | `/Sig` |
| `/Filter` | shall (j) | Table 252, required | `/Adobe.PPKLite`, as in TS 119 144-2; a verifier may use another handler |
| `/SubFilter` | shall be `ETSI.CAdES.detached` (l) | Table 252 | that value |
| `/Contents` | shall: DER `SignedData`, one `SignerInfo` (h, §4.1 a) | Table 252 | hexadecimal string |
| `/ByteRange` | shall cover the entire file but `/Contents` (k) | §12.8.1, Table 252 | two ranges |
| `/M` | shall (g) | Table 252, §7.9.4 | claimed UTC time |
| `/Location`, `/Name`, `/ContactInfo` | may | Table 252 | only if the caller gives them. ISO wants `/Name` only when the name cannot be taken from the signature |
| `/Reason` | forbidden next to `commitment-type-indication` or `signature-policy-identifier` (d, m) | Table 252 | only if given, and refuse the combination |
| `/Cert` | shall not | Table 252 | never |
| `/Reference` | not in T1, so ISO applies | Tables 252, 253 | only for certification and field locks |
| `/V` | not in T1 | Table 252: 1 if `/Reference` is critical to validation, default 0 | omit without `/Reference`; with it, 1 (*inference*: DocMDP and FieldMDP are there to be enforced) |
| `/R` | not in T1 | Table 252: shall not be used since PDF 1.5 | never |
| `/Changes`, `/Prop_Build`, `/Prop_AuthTime`, `/Prop_AuthType` | not in T1 | Table 252, optional | omit |

All values in the dictionary shall be direct objects when there is a `/ByteRange` (ISO §12.8.1). The dictionary itself has to be an indirect object if `/Perms` points at it (ISO Table 258).

### `/ByteRange` and `/Contents`

- ISO only recommends covering the whole file (§12.8.1, "should"). EN makes it mandatory (k), so no other range is allowed.
- The gap is the string **with its `<` and `>`**: it fits exactly between the ranges, and the unused space is zeros before `>` (ISO §12.8.3.3.2).
- EN (i) says the requirements of ISO §12.8.3.2 and §12.8.3.3 shall not be used, and the padding rule sits in §12.8.3.3.2. EN gives no other rule, so follow it (*inference*).
- The space is allocated before the digest is computed (ISO Table 252; EN §5.4.3 note). No text gives a size or a minimum, and nothing can enlarge it afterwards: the second range of `/ByteRange`, already signed, would move.
- `/Contents` is never encrypted (EN §5.5). ISO §7.6.1 does not list this exception.
- A reader must cut the padding at the DER length: `cades::decode` rejects trailing data today (`src/ber.rs`).

### `/M` against `signing-time`

- `/M` shall be present and `signing-time` **shall not** (T1). ISO prefers the opposite (`/M` only when the time is not in the signature, Table 252); EN overrides it.
- Write `D:YYYYMMDDHHmmSSZ`. ISO §7.9.4 allows `Z` with no offset after it.
- Draft EN V1.3.0 (g) relaxes this: for PDF 1.7, `signing-time` should not be present, and if both are, they shall agree. A reader should not treat `signing-time` as fatal.

### CAdES attributes

EN §6.3: the attributes CAdES defines and T1 does not list shall not be present.

| Attribute | Status | Source |
| --- | --- | --- |
| `SignedData.certificates` with the signing certificate | shall | (a) |
| Certificates for path building not available to the verifier | should | (b) |
| `content-type` = `id-data`, `message-digest` | shall | (c) |
| `signing-certificate-v2` | shall for any hash but SHA-1 | (e, f); CAdES §6.3 (h, i) |
| `signer-attributes-v2`, `signature-policy-identifier` | may, 0 or 1 | T1 |
| `content-time-stamp` | may, any number | T1 |
| `commitment-type-indication` | may, 0 or 1, only without `/Reason` | (d) |
| `signature-time-stamp` | should not at B-B; one of the two routes to B-T, any number, in DER | T1 `*` (§6.2.2); (n, o, p) |
| `signing-time` | **shall not** | T1 |
| `signer-location`, `content-hints`, `mime-type`, `content-reference`, `content-identifier`, `countersignature`, `signature-policy-store` | **shall not**: not in T1 | §6.3 |
| `cms-algorithm-protection` | **shall not**: not in T1 | §6.3; CAdES §5.2.13 |

The last row is new, and the inventory misses it. EN cites CAdES undated (§2.1), so the latest version applies, and V1.3.1 defines the attribute (§5.2.13). Draft EN V1.3.0 does not list it either. DSS 6.5.1 writes it in its PAdES signatures all the same (`CMSSignedAttributeTableGenerator`), and has no check for it when validating, so it will not flag the mistake. Without it, nothing signed protects the hash algorithm of an ECDSA or RSA-PSS signature (CAdES §6.3 note 8).

MD5 shall not be used (§6.2.1). SHA-1 is only discouraged, by reference to TS 119 312.

### Extensions dictionary

EN §5.6 says the catalog *should* carry `/ESIC` with `/ExtensionLevel 2` for `ETSI.CAdES.detached`, level 1 for a document time stamp, and both if both are used. Two problems:

- Both is impossible as written: a dictionary cannot repeat a key (ISO §7.3.7), and ISO §7.12.1 gives each prefix one dictionary.
- `/BaseVersion /1.7` shall not exceed the PDF version, in the header and in the catalog (ISO §7.12.3), so a PDF 1.4 cannot carry it.

The EN §5.6 note accepts one `/ADBE` entry with `/ExtensionLevel 8` for both. DSS writes it, and nothing when the file is below 1.7 or is 2.0 (`AbstractPDFSignatureService`).

## 2. Signature fields

| Subject | Requirement | Source |
| --- | --- | --- |
| Field | `/FT /Sig`; `/V` is the signature dictionary | ISO §12.7.4.5 |
| Where it hangs | An indirect object, in `/Fields` of the `/AcroForm` of the catalog | ISO §12.7.2, §12.7.3.1, Table 218 |
| Widget | `/Subtype /Widget`, `/Rect`; may be merged with the field if it is the only one. The page's `/Annots` refers to it, and no other page's | ISO §12.5.2, §12.5.6.19, Tables 164 and 188 |
| Name | `/T` without a period; the full name joins the ancestors'. Two fields with the same full name are the same field, so a new one needs a free name (*inference*) | ISO §12.7.3.2 |
| Invisible | `/Rect` of zero width and height. A field with the Hidden or NoView flag counts as not visible too | ISO §12.7.4.5, Table 165 |
| Appearance | `/AP` is optional, signing "usually" updates it | ISO Table 164, §12.7.4.5 note 2 |
| `/SigFlags` | Bit 1, there is a signature field; bit 2, saving must be incremental. With a signature both hold: 3. Reserved bits are 0 | ISO Tables 218 and 219 |
| Signing an existing empty field | Add `/V`, with the rest of the field as it was. A field can be empty by inheritance: `/FT` and `/V` are inheritable | ISO §12.7.4.5 note 2, Table 220 |
| `/Lock` | When the field is signed, its `/Action` and `/Fields` are copied into a FieldMDP signature reference | ISO §12.8.2.4, Tables 232, 233 and 256 |
| `/SV` (seed values) | With its bit set in `/Ff`, a constraint on `/Filter`, `/SubFilter` or `/Reason` that is not met means signing **shall not** take place | ISO Table 234 |

**Several signatures.** One `SignerInfo` per PDF signature (EN §4.1 a), so each signer has its own field and dictionary, and each signature results in an incremental save (ISO Table 252, `/Changes`). An update appends and leaves what was there intact; its cross-reference section lists only what changed, and its trailer repeats the previous entries and adds `/Prev` (ISO §7.5.6). At the moment of signing `/ByteRange` covers all revisions; "the entire file" in (k) can only mean the revision signed, which draft V1.3.0 says outright (§4.1 a, k). CAdES co-signing and countersigning have no place in a PDF signature.

**FieldMDP `/Data`.** Table 253 requires it and makes it an indirect reference, against the rule that all values are direct. The specific rule should win (*inference*); DSS has to confirm it.

## 3. Certification and DocMDP

- At most one per document, and it **shall be the first signed field** (ISO §12.8.1, §12.8.2.2.1).
- It is a normal signature plus `/Reference` with `/TransformMethod /DocMDP` and `/TransformParams` `/P` 1, 2 or 3 (default 2) and `/V /1.2`, a name (ISO Tables 253 and 254).
- `/Perms << /DocMDP … >>` in the catalog is optional. It turns detection into prevention: readers shall then enforce `/P` (ISO §12.8.1, §12.8.4, Table 258).
- A legal attestation dictionary (`/Legal`) *should* go with it, with counts of every content that may render unexpectedly (ISO §12.8.5, Table 259).
- `/DigestMethod` of the signature reference admits MD5 or SHA-1 only, with MD5 as default (Table 253). EN forbids MD5 as a digest algorithm (§6.2.1), and no entry of the table carries such a digest, so omit it (*inference*).

| `/P` | Another signature | Document time stamp |
| --- | --- | --- |
| 1 | No: any change invalidates it (ISO Table 254) | Yes: DocMDP ignores it (EN §5.4.3, §5.4.2.3 note) |
| 2 | Yes: "signing" is permitted (Table 254) | Yes |
| 3 | Yes, and annotations too | Yes |

With `/P` 2, ISO does not say whether "signing" includes **creating** the field. EN §5.4.2.3 note says 2 and 3 allow additional signatures after the certification.

## 4. B-T

T1 (n) accepts either route, any number of each (p).

| | Signature time stamp | Document time stamp |
| --- | --- | --- |
| What it is | Unsigned CAdES attribute (CAdES §5.3) | A signature dictionary with `/Type /DocTimeStamp` in a new revision (EN §5.4.3) |
| What it covers | The signature value of that signer | The entire document, through `/ByteRange` |
| Where it goes | Inside the space already reserved (q) | New space of its own |
| Who reaches B-T | That signature | Every earlier signature in the file (*inference* from its coverage) |
| DocMDP `/P` 1 | Not affected: no revision is added | Ignored (EN §5.4.3) |
| Later signature in the file | **Breaks it**: its `/ByteRange` covers these bytes (*inference* from k) | No effect on it |

**Document time stamp dictionary** (EN §5.4.3): `/SubFilter` should be `ETSI.RFC3161` (shall at B-LTA, y); `/Contents` is the `TimeStampToken` in hexadecimal and its imprint is the hash of the `/ByteRange` bytes; `/V` is 0 if present; `/Filter` is still required (ISO Table 252). Forbidden: `/Cert`, `/Reference`, `/Changes`, `/R`, `/Prop_AuthTime`, `/Prop_AuthType`. Should not be there: `/Name`, `/M`, `/Location`, `/Reason`, `/ContactInfo`. EN does not say it needs a field; being a "standard Signature Dictionary", it goes in one like any other (*inference*).

**When the token does not fit**, the standard gives no repair. `/Contents` cannot grow, so a signature time stamp is no longer possible. EN (q) names the alternative: a document time stamp. If what does not fit is a document time stamp, nothing is lost: prepare the revision again with more space and ask for another token, since the digest changes.

**Sizes.** The B-B part can be computed before signing: attributes, certificates and the length of the signature value are known (ECDSA has a maximum). The token cannot. rades' test tokens are about 1.8 KB (`tests/tsa`); DSS reserves 9,472 bytes for everything, and AutoFirma 27,000 for a document time stamp. Tokens of real TSAs: UNVERIFIED, not measured.

## 5. TS 119 144-2 V2.1.1

The cases target V1.1.1 of EN, which already had requirements (d), (i) and (m) and the rule on unlisted attributes.

"CAdES side" is whether rades can already build the attributes. **No case works with `cades::sign` as it is**: it always writes `signing-time` and `cms-algorithm-protection`, both forbidden. `Content::Digest` already takes the digest of the `/ByteRange` bytes.

| Case | Content | Still allowed | CAdES side |
| --- | --- | --- | --- |
| `BB/1` | Mandatory only | Yes | Ready |
| `BB/2` | `/Location`, `/ContactInfo`, `/Reason` | Yes | Ready |
| `BB/3` | `content-time-stamp` | Yes; the token covers the `/ByteRange` bytes, so the file is laid out before asking for it | Ready |
| `BB/4` | Claimed attribute | Yes. Its description also asks for a signature time stamp, its pass criteria do not: a slip | Ready |
| `BB/5` | Certified attribute | Yes; same slip | Not created, excluded as `CAdES/BB/2` |
| `BB/6` | Policy **and** `/Reason` | **No**: (m) | Ready without `/Reason` |
| `BB/7` | SHA-1, `signing-certificate` v1 | Not forbidden, against a "should" (§6.2.1) | Excluded as `CAdES/BB/9` |
| `BT/1` | Signature time stamp | Yes | Ready |
| `BT/2` | `BT/1` and a claimed attribute | Yes | Ready |
| `BT/3` | `BT/1`, policy and commitment type | Yes: there is no `/Reason` | Ready |
| `BT/4` | `BT/1` and `content-time-stamp` | Yes | Ready |

No case covers the document time stamp route, several signatures, an existing field, a lock or certification. TS 119 144-4 V1.1.1 has the assertions on a generator. They confirm the prohibitions (`PAdES_BS/CMSST/1`, `PAdES_BB/SL/1`, `CH/1`, `CI/1`, `CR/1`, `CS/1`, `SDCERT/1`, `SDR/1`, `SDR/2`) and either route to B-T (`PAdES_BS/TT/1`).

## 6. The inventory's UNVERIFIED clauses

| Claim | Result |
| --- | --- |
| `adbe.x509.rsa_sha1` is the PKCS#1 `/SubFilter` (§12.8.3.2) | Confirmed; certificates in `/Cert` |
| Invisible field is a zero-size widget (§12.7.4.5, §12.5.6.19) | Confirmed in §12.7.4.5; §12.5.6.19 only defines the widget. Hidden and NoView count too |
| Visible field is a widget with an appearance (O-18) | Confirmed: `/AP`, §12.7.4.5 and §12.5.5 |
| Invisible signature (O-19) | The clause is §12.7.4.5 |

## Recommendation

1. **Write only what T1 allows.** The PAdES options are a type of their own: claimed roles, policy, commitment type, content time stamp, certificates, `/Location`, `/ContactInfo`, `/Name` and `/Reason`. Forbidden attributes cannot be expressed; `/Reason` with a policy or a commitment type is an error. `signing-time` and `cms-algorithm-protection` are left out.
2. **Fixed dictionary**: `/Type /Sig`, `/Filter /Adobe.PPKLite`, `/SubFilter /ETSI.CAdES.detached`, `/M` in UTC with `Z`, two ranges, padding with zeros. The signature dictionary is an indirect object with direct values.
3. **Every signature is an incremental update.** It signs a named empty field, or creates one with a free name, an empty `/Rect` and the Print and Locked flags. `/SigFlags` becomes 3.
4. **Honour the field**: copy `/Lock` to FieldMDP. If `/SV` has a required constraint rades does not meet or does not know, refuse.
5. **Certification, `/P` 1 to 3**, with `/Reference` and `/Perms`, only when there is no signature or time stamp before. After one with `/P` 1, refuse another signature and allow a document time stamp; with 2 and 3 allow both. No `/Legal`: record the "should" as not followed.
6. **Both B-T routes, the caller chooses.** The reservation is the exact size of the B-B plus an allowance for time stamps that the caller can set. If the token does not fit, the error says how much was needed and how much there was, and the caller decides on a document time stamp. Refuse a signature time stamp when a later `/ByteRange` covers the signature.
7. **One primitive underneath**: prepare a revision with a gap, give out the digest of its `/ByteRange`, fill the gap. Signatures, content time stamps and document time stamps all need it (input for #129).
8. **Extensions**: `/ADBE` level 8 when header and catalog allow 1.7, the file is not 2.0, and neither `/ADBE` 8 nor `/ESIC` is there. Never raise the version of a file for it.
9. **Tests**: `BB/1` to `BB/4` and `BT/1` to `BT/4`; `BB/6` without `/Reason`, plus a test that the combination is refused; `BB/5` and `BB/7` excluded by name. Our own cases for what TS 119 144-2 does not cover, and a matrix with the rows of TS 119 144-4.

### Alternatives rejected

| Alternative | Why not |
| --- | --- |
| Reuse `cades::Options` and drop or ignore what is forbidden | It would lose attributes in silence |
| Keep `cms-algorithm-protection`, as DSS does | Against the letter of EN §6.3 |
| `signing-time` as well as `/M` | Forbidden in V1.2.1; only a draft allows it |
| Several signers in one `SignedData` | EN §4.1 a) |
| One fixed reservation, as DSS | Wastes space at B-B and still fails with a long chain or token |
| Fall back to a document time stamp on our own | It adds a revision the caller did not ask for, and a round trip to the TSA |
| Document time stamp as the only route | Every `BT` case uses a signature time stamp |
| `adbe.pkcs7.detached` for new signatures | Not PAdES baseline (l) |
| Hidden flag for invisible fields | Valid in ISO, but a zero `/Rect` is the form it prescribes |
| Two `/ESIC` entries | Not a valid dictionary |

### For the maintainer

- **`cms-algorithm-protection`**: the letter forbids it, the oracle writes it, and it protects ECDSA and RSA-PSS. The recommendation follows the letter.
- **PDF 2.0 files**: V1.2.1 builds only on ISO 32000-1. Whether rades signs them without claiming the level, or refuses them, is a scope decision (#132).
- **Creating a field after a certification with `/P` 2**: allowed here on the strength of an informative note. The trial (#131) should ask DSS.
- **The default allowance for time stamps** needs the size of real tokens, from the TSAs rFirma uses.

### UNVERIFIED

- What ISO 32000-2 says of any of this, and whether it or PDF/A asks for other widget flags or an appearance in an invisible field.
- How Adobe's reader treats `/V 1`, a missing `/DigestMethod` and FieldMDP `/Data`.
- Token sizes of production TSAs.

## Sources

- [EN 319 142-1 V1.2.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.02.01_60/en_31914201v010201p.pdf), [V1.1.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.01.01_60/en_31914201v010101p.pdf) and [draft V1.3.0](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.03.00_20/en_31914201v010300a.pdf)
- [EN 319 122-1 V1.3.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31912201/01.03.01_60/en_31912201v010301p.pdf)
- [PDF 32000-1:2008](https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/PDF32000_2008.pdf), Adobe's copy of ISO 32000-1
- TS 119 144-2 V2.1.1 and [TS 119 144-4 V1.1.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11914404/01.01.01_60/ts_11914404v010101p.pdf)
- DSS 6.5.1 and AutoFirma, read in their checkouts only for the behaviour quoted
