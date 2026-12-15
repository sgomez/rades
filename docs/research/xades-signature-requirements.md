# What the standards require of a XAdES signature at B-B and B-T

Resolves [#236](https://github.com/sgomez/rades/issues/236). Researched 2026-12-16 from the texts listed in [Sources](#sources).

**EN** is EN 319 132-1 V1.3.1, **T2** its Table 2 (§6.3) with the letter of the requirement, **DSIG** is XMLDSig 1.1, **RFC** is RFC 9231, **TA** is an assertion of TS 119 134-4 V1.1.1, which targets the 2016 EN. *Inference* marks what follows from the text but is not written in it.

Where an excerpt in EN and its schema file differ, the schema file wins (EN §4.2).

## 1. Elements of `ds:Signature`

Order and cardinality come from the schema: `SignedInfo`, `SignatureValue`, `KeyInfo`, `Object`* (DSIG §4.2). A generated signature must be laxly schema valid (DSIG §4.2).

| Element | B-B and B-T | Source |
| --- | --- | --- |
| `ds:Signature/@Id` | required in practice: `QualifyingProperties/@Target` shall refer to it | EN §4.3.1; optional in DSIG §4.2 |
| `ds:CanonicalizationMethod` | 1; C14N 1.0, C14N 1.1 or exclusive C14N; "with comments" should not be generated | T2 (d, e) |
| `ds:SignatureMethod` | 1 | DSIG §4.4.2 |
| `ds:Reference` | at least 2: one data object and `SignedProperties` | T2; EN §4.4.2 |
| `ds:Transforms` | 0 or 1 per reference; a canonicalization shall be one of (d), any other should be one of the six of (g) | T2 (f, g) |
| `ds:DigestMethod`, `ds:DigestValue` | 1 each; MD5 shall not be used | DSIG §4.4.3; EN §6.2.1 |
| `ds:SignatureValue/@Id` | optional; needed to be countersigned by `#id` (§4 below) | DSIG §4.3 |
| `ds:KeyInfo/ds:X509Data` | exactly 1, with the signing certificate in `ds:X509Certificate` | T2 (a) |
| Other certificates of the path | should, in the same `X509Data`, if the verifier cannot get them | T2 (b, c) |
| `ds:KeyValue`, `ds:KeyName`, other children of `KeyInfo` | neither listed nor forbidden | DSIG §4.5 |
| `ds:Object` with the properties | 1, holding exactly one `QualifyingProperties` | EN §4.4.1, §6.3 |
| `QualifyingPropertiesReference` | **shall not**: baseline allows only direct incorporation | EN §6.3 note 1; TA `INCORPORATION/3` |
| Other `ds:Object` | any number, anywhere among the objects | EN §4.4.1 |

**Unlisted is not forbidden.** PAdES forbids at baseline the CAdES attributes its table does not list (EN 319 142-1 §6.3); EN §6.3 has no such sentence. What closes the set here is §4.3.4 to §4.3.6: `xsd:any` shall only hold elements some version of EN 319 132 specifies.

**No container may be empty** (EN §4.3.1 to §4.3.7). So a countersignature with no `DataObjectFormat` nor other data object property has no `SignedDataObjectProperties` at all.

### The reference to `SignedProperties`

- `Type="http://uri.etsi.org/01903#SignedProperties"` is mandatory (EN §4.4.2). There is no version in that URI.
- Its digest input is the `SignedProperties` element, so `URI="#id"` with `SignedProperties/@Id`. The schema leaves the `Id` optional; it is needed in practice (*inference*).
- With no canonicalization transform the node-set is serialized with C14N 1.0, and DSIG recommends not relying on that default (DSIG §3.1.1, §4.4.3.2).

### Other `Type` and `Id` values

| Reference to | `Type` | Source |
| --- | --- | --- |
| A `ds:Object` | `http://www.w3.org/2000/09/xmldsig#Object` | DSIG §4.4.3.1, §4.6: optional and advisory |
| A `ds:Manifest` | `http://www.w3.org/2000/09/xmldsig#Manifest` | DSIG §4.4.3.1, §5.1: same |
| A countersigned `SignatureValue` | `http://uri.etsi.org/01903#CountersignedSignature` | EN §5.2.7.1 |
| Any other data | none | |

- `Type` describes what is pointed at, not its content: an object that holds a manifest is still `#Object` (DSIG §4.4.3.1).
- `ds:Reference/@Id` is optional in DSIG, but `DataObjectFormat`, `CommitmentTypeIndication` and `IndividualDataObjectsTimeStamp` point at it. As `DataObjectFormat` is mandatory, every data reference needs one, also inside a manifest.
- An `Id` must be unique in the whole document, not only in the signature (DSIG §2, from XML 1.0).
- At most one reference per `SignedInfo` or `Manifest` may omit `URI` (DSIG §4.4.3.1).

## 2. Qualifying properties

The order of the signed ones is fixed by `xsd:sequence`; the unsigned ones go in any order (schema; EN §4.3.4 to §4.3.6).

| Property | B-B | B-T | Number | Rules |
| --- | --- | --- | --- | --- |
| `SigningTime` | shall | shall | 1 | UTC (h), an `xsd:dateTime`; write `Z` |
| `SigningCertificateV2` | shall | shall | 1 | First `Cert` is the signer; no `Cert/@URI` (i); `IssuerSerialV2` should not be there (j) |
| `SignaturePolicyIdentifier` | may | may | 0 or 1 | §5.2.9; see below |
| `SignatureProductionPlaceV2` | may | may | 0 or 1 | Not empty (§5.2.5) |
| `SignerRoleV2` | may | may | 0 or 1 | Not empty; claimed, certified, signed assertions (§5.2.6) |
| `DataObjectFormat` | conditioned | conditioned | 1 per signed data object | (k); exactly one `MimeType` and `ObjectReference` (l) |
| `CommitmentTypeIndication` | may | may | any | §5.2.3 |
| `AllDataObjectsTimeStamp`, `IndividualDataObjectsTimeStamp` | may | may | any | §5 below |
| `CounterSignature` | may | may | any | §4 below |
| `SignaturePolicyStore` (1.4.1) | conditioned | conditioned | 0 or 1 | Only with a policy that has `SigPolicyHash` (m) |
| `SignatureTimeStamp` | should not | shall | B-T: at least 1 | One token each (n), made before the certificate expires or is revoked (o) |
| `CertificateValues`, `RevocationValues`, `AnyValidationData`, `TimeStampValidationData`, `AttrAuthoritiesCertValues`, `AttributeRevocationValues`, `ArchiveTimeStamp` (1.4.1), `RenewedDigestsV2` | should not | should not | | T2 `*`; B-LT and B-LTA material |
| The `…RefsV2`, `CompleteRevocationRefs`, `AttributeRevocationRefs`, `SigAndRefsTimeStampV2`, `RefsOnlyTimeStampV2` | should not | should not | | T2 `*`; forbidden from B-LT up, so they block augmentation (§6.2.2 note) |
| `SigningCertificate`, `SignerRole`, `SignatureProductionPlace`, `CompleteCertificateRefs`, `AttributeCertificateRefs`, `SigAndRefsTimeStamp`, `RefsOnlyTimeStamp`, `ArchiveTimeStamp` (1.3.2) | **shall not** | **shall not** | 0 | T2, §4.3.4, §4.3.6, Annex D |
| `RenewedDigests` (v1) | **shall not** in new signatures | **shall not** | 0 | Annex A.2 |
| `UnsignedDataObjectProperties` | no property is defined for it | same | 0 | §4.3.7 note; TA `UNSIGDOPROP/2` |

### `DataObjectFormat`

- One for **each** signed data object but `SignedProperties` (k). A reference to the signature's own `KeyInfo` is a signed data object too, so it needs one (*inference* from the letter).
- A countersignature that signs only its properties and the countersigned signature shall have none. If it signs more data, one for each of those (k).
- `MimeType` is mandatory at baseline (l), though §5.2.4 alone accepts `Description` or `ObjectIdentifier`.
- If the reference points at a `ds:Object` with `MimeType` or `Encoding`, the values shall match (§5.2.4).
- `ObjectReference` points at the `ds:Reference` (`#id`), not at the data (§5.2.4).

### `CommitmentTypeIndication`

- The identifier is a URI, **shall not** be an OID and has no `Qualifier` (§5.2.3). TS 119 172-1 Annex B gives each generic type both an OID and a URI (`http://uri.etsi.org/01903/v1.2.2#ProofOfOrigin`). rades' `CommitmentType::Other` holds only an OID and cannot be written here.
- It names `AllSignedDataObjects` or the list of references; the `SignedProperties` reference is never in that list (§5.2.3; TA `CTI/2`).
- The qualifiers are free XML, not DER values as in CAdES.

### Signature policy

- `SignaturePolicyId` requires `SigPolicyHash` (schema); `ds:Transforms` and the qualifiers are optional.
- `SignaturePolicyImplied` **is allowed**, unlike in CAdES (EN 319 122-1 §5.2.9.1). Nothing in T2 restricts it.
- An OID goes as `urn:oid:…` with `Qualifier="OIDAsURN"`. The prose says `OIDASURN` in §5.1.2 and calls the attribute `QualifierType` in §5.2.9.2; the schema has `OIDAsURN` and `Qualifier`. If the object has both an OID and a URI, the URI should be used (§5.1.2).
- Qualifiers: `SPURI` and `SPUserNotice` in the 1.3.2 namespace, `SPDocSpecification` in 1.4.1 (§5.2.9.2).
- The transform `…/SignaturePolicy/SPDocDigestAsInSpecification` requires `SPDocSpecification` and cannot be used anywhere else (§5.2.9.1).
- `SignaturePolicyStore` always carries `SPDocSpecification` and then the document or a local URI (schema, §5.2.10).

## 3. Packagings

EN has no rule of its own: it sets no packaging and bans none. All of this is DSIG.

| Packaging | Reference | Transforms | Notes |
| --- | --- | --- | --- |
| Enveloped | `URI=""`, or `#id` of an ancestor | enveloped-signature, then C14N | §6.6.4. Both forms **drop the comments** of the data before any transform (§4.4.3.3): comments are not signed |
| Enveloping, XML | `#id` of the `ds:Object` | C14N | The digest covers the `Object` tags (§4.6) |
| Enveloping, any bytes | `#id` of the `ds:Object`, content in base64 | base64 | The digest covers the decoded bytes, without the tags (§4.6, §6.6.2) |
| Detached | Any URI outside the document, or none on one reference | none needed | Always octets, never parsed unless a transform asks for it (§4.4.3.2). A fragment in an external URI is not recommended |
| Internally detached | `#id` of a sibling | C14N | §2, §10. "Internally detached" is not a term of DSIG or EN |

- **Which attribute is an ID** in somebody else's XML depends on its DTD or schema, which rades does not read. *Inference*: `xml:id` is safe, anything else needs the caller to say so.
- **Several references** are the normal case: the data objects in the caller's order, which is also the order of the time stamp input (§5 below).
- **Transforms that shall be supported**: (d) and (g) say of all six canonicalizations and six transforms, XSLT and the OOXML relationships transform included, that they "shall be supported". Note 6 gives the reason only for "with comments": interoperability when validating. TA `REF/TR/1` only tests what a generator writes.

### Signed `ds:Manifest`

- The manifest sits in a `ds:Object` and is signed through a reference to it (DSIG §5, §5.1).
- Core validation checks the digest of the manifest, not those inside it: that is the application's decision, and in a nested manifest perhaps not even the outer digest is checked (DSIG §5.1).
- The references inside count as signed data objects: `DataObjectFormat`, commitments and individual time stamps may point at them (EN §5.2.3, §5.2.4, §5.2.8.2, note 8). `AllDataObjectsTimeStamp` covers the manifest but not what it points at (§5.2.8.1 note 2).
- EN does not say whether (k) then asks for one `DataObjectFormat` for the manifest, for each reference inside, or both. Both sets are signed data objects, so writing both meets every reading (*inference*).

## 4. Co-signatures and countersignatures

### Co-signatures

Neither text defines them: a co-signature is another `ds:Signature` in the same document. The trap is in the enveloped case.

- The enveloped-signature transform removes **only the signature that contains it** (DSIG §6.6.4). Adding a second one inside the signed content breaks the first. DSIG §6.6.3 and the introduction of XPath Filter 2.0 describe this very case.
- The first signature has to exclude the others from the start, with `not(ancestor-or-self::ds:Signature)` in XPath or a `subtract` in Filter 2.0. DSIG §6.1 prefers Filter 2.0. It cannot be repaired afterwards.
- The second signature, if it uses enveloped-signature, **covers the first one whole**, unsigned properties included: time-stamping or countersigning the first later breaks the second (*inference*).
- The price of excluding every signature: one that was part of the content is left unprotected.
- With references to siblings (internally detached), enveloping or detached signatures there is no interaction, unless a reference covers the other signature.

### Countersignatures

| | Enveloped | Detached |
| --- | --- | --- |
| Where | `CounterSignature`, an unsigned property of the countersigned signature, one `ds:Signature` each (§5.2.7.2) | Any other `ds:Signature` (§5.2.7.1) |
| What marks it | Its place; `Type` is not demanded | `Type="…01903#CountersignedSignature"` |
| What it covers | The whole `ds:SignatureValue` element, tags included, canonicalized | The `ds:SignatureValue` element, by DSIG's rules |
| Other references | allowed, e.g. earlier countersignatures | allowed |
| Baseline | It may be plain XMLDSig or XAdES; its own level is judged apart | same |

- Nesting is allowed both ways: a countersignature may hold its own `CounterSignature`, or a later one may also reference the earlier values (§5.2.7.2 notes 2 and 3).
- The reference needs `SignatureValue/@Id`. If a foreign signature has none, adding it changes the element that its signature time stamps and countersignatures cover (*inference*), and it is not our byte to change.
- Adding an unsigned property never breaks its own signature, since none of it is signed (§4.3.6). It breaks any **other** signature whose references cover it.
- Once there is an `ArchiveTimeStamp`, the countersignatures before it cannot be modified (§5.2.7.2).

## 5. Time stamps

Only RFC 3161 tokens at baseline (§6.3), so never `XMLTimeStamp`. `ds:CanonicalizationMethod` is optional in the schema, but every new property **shall** include it (§4.5).

| | `AllDataObjectsTimeStamp` | `IndividualDataObjectsTimeStamp` | `SignatureTimeStamp` |
| --- | --- | --- | --- |
| Kind | signed, before signing | signed, before signing | unsigned |
| Mechanism | implicit, no `Include` (§5.2.8.1) | one `Include` per reference, `referencedData="true"` in each (§5.2.8.2) | implicit (§5.3) |
| Input | Every reference in `SignedInfo` but `SignedProperties`, in order | The references named, in the order of the `Include` elements; they may be inside a signed manifest | The `ds:SignatureValue` element, tags and attributes included |
| Tokens in each | 1 or more | 1 or more | exactly 1 (n) |

**What each reference contributes** (§5.2.8.1, §5.2.8.2): the data after dereferencing and **after its transforms**. If that is a node-set, it is canonicalized with the time stamp's own algorithm; if it is octets, it goes in as it is. The pieces are concatenated with nothing between them, and the hash of the whole is the imprint.

- **If the last transform is a canonicalization, the result is octets** and the time stamp's algorithm is not used. The input is then the same bytes the reference digests. Without it, the reference uses C14N 1.0 by default and the time stamp its own, so the two can differ (*inference* from DSIG §4.4.3.2).
- References to `KeyInfo`, to a manifest or to a countersigned value also go into `AllDataObjectsTimeStamp`: only `SignedProperties` is excluded.
- **The signature time stamp covers the element, not the decoded value.** With inclusive C14N it also covers the namespaces in scope from the ancestors, so moving the signature to another document breaks it; with exclusive C14N, only the `ds` prefix in use (DSIG §6.5, §7.3).
- For the same reason the base64 text of `SignatureValue`, line breaks included, and its `Id` must never be rewritten.
- The content time stamp goes inside `SignedProperties`: it is asked for before the signature value, and it changes the data to sign. Its time shall be earlier than that of the signature time stamp (TA `SIGTST/2`).
- `EncapsulatedTimeStamp` is the base64 of the token. No `Encoding` means DER; a BER token needs `Encoding="http://uri.etsi.org/01903/v1.2.2#BER"` (§5.1.3). rades already turns tokens into DER.

## 6. Algorithms

EN only says "should" follow TS 119 312 (§6.2.1), which in turn requires these URIs (V2.1.1 §10.3, Tables 15 and 16). RFC 9231 obsoletes RFC 6931, which EN cites undated and only as information.

In the table `more01` is `http://www.w3.org/2001/04/xmldsig-more#`, `more07` `http://www.w3.org/2007/05/xmldsig-more#`, `more21` `http://www.w3.org/2021/04/xmldsig-more#` and `enc` `http://www.w3.org/2001/04/xmlenc#`.

| | SHA-256 | SHA-384 | SHA-512 | SHA3-256, -384, -512 |
| --- | --- | --- | --- | --- |
| Digest | `enc` `sha256` | **`more01`** `sha384` | `enc` `sha512` | `more07` `sha3-N` (RFC §2.1.5) |
| RSA PKCS#1 v1.5 | `more01` `rsa-sha256` | `more01` `rsa-sha384` | `more01` `rsa-sha512` | **no URI** (TS 119 312 Table 16 note 2) |
| RSA-PSS | `more07` `sha256-rsa-MGF1` | `more07` `sha384-rsa-MGF1` | `more07` `sha512-rsa-MGF1` | `more07` `sha3-N-rsa-MGF1` |
| ECDSA | `more01` `ecdsa-sha256` | `more01` `ecdsa-sha384` | `more01` `ecdsa-sha512` | **`more21`** `ecdsa-sha3-N` (RFC §2.3.6; not in RFC 6931) |

**RSA-PSS** has two forms:

- Without parameters (RFC §2.3.10): MGF1 with the same hash, a salt as long as the hash and trailer `0xBC`. That is exactly rades' `SignatureAlgorithm::RsaPss`, so nothing else needs to be written.
- With parameters (RFC §2.3.9): `more07` `rsa-pss` and an `RSAPSSParams` element. If it omits the hash, the default is **SHA-256**, not the SHA-1 of RFC 8017. A reader needs this form.
- The example in RFC §2.3.10 writes `SHA3-256-rsa-MGF1` in capitals; the list of identifiers has it in lower case, and so does TS 119 312. Use the list.

**ECDSA**: `SignatureValue` is the base64 of `r ‖ s`, each padded to the size of the order of the curve: 32, 48 and 66 octets for P-256, P-384 and P-521 (DSIG §6.4.3, RFC §2.3.6). It is not DER. rades takes the value in DER, so it has to convert it, and the width comes from the **curve** of the certificate, not from the hash.

**RSA** values are the octets in base64. DSIG §6.4.2 requires keys of at least 2048 bits to create a signature.

**EdDSA**, for when rades has it: RFC §2.3.12 says `more21` `eddsa-ed25519`, TS 119 312 Table 16 says `more21` `ed25519`. They contradict each other, and TS 119 312 gives RFC 9231 as its source.

## 7. TS 119 134-2 V1.1.1

The cases target the 2016 EN. They set the signed properties but neither the packaging nor the algorithms. "Attributes" compares with what rades already excluded for CAdES (`CAdES/BB/2`).

| Case | Content | Still allowed | For rades |
| --- | --- | --- | --- |
| `BB/1`, `BB/2` | Mandatory properties, one and two objects | Yes | In |
| `BB/3`, `BB/4` | Commitment for all the objects, for one | Yes | In |
| `BB/5` | `SignatureProductionPlaceV2` | Yes | In |
| `BB/6` | X.509 attribute certificate | Yes | Excluded as in CAdES |
| `BB/7` | Claimed role | Yes; its `xades:Claimed` is `ClaimedRoles/ClaimedRole` in the schema | In |
| `BB/8` | Signed assertion | Yes | Excluded with `BB/6` |
| `BB/9` | `BB/6` and `BB/8` | Yes | Excluded with both |
| `BB/10` | `CounterSignature` | Yes; the countersignature has no `DataObjectFormat` (k) | In |
| `BB/11`, `BB/12` | Time stamp over all, over one object | Yes | In |
| `BB/13` | `BB/4`, `5`, `9`, `10` and `12` at once | Yes | In with a claimed role instead |
| `BB/14` | Policy with hash, `SPURI` and user notice | Yes; `xades:UserNotice` is `SPUserNotice` | In |
| `BB/15` | Policy with `SPURI` and `SPDocSpecification` | Yes. Its note says no policy syntax existed in 2016; any specification can be named | In |
| `BB/16`, `BB/17` | `BB/14` and a store with the document, with a local URI | Yes; they leave out `SPDocSpecification`, which the schema requires in the store | In, with it |
| `BT/1` | `BB/1` and a signature time stamp | Yes | In |
| `BT/2` | `BB/12` and a signature time stamp | Yes | In |
| `BT/3` | Two signature time stamps of different TSAs | Yes: two properties, one token each (n) | In |
| `BT/4` | Commitment, place, attribute certificate, countersignature, time stamp over one object, policy without qualifiers, signature time stamp | Yes | In with a claimed role instead |

**The current text forbids none of the 21 cases.**

**No `AUG` case ends at B-T.** `AUG/1` and `AUG/2` start at B-T (`BT/1`) and end at B-LTA; `AUG/3` and `AUG/4` start from `AUG/1` (§9, Table 7). All four are out with B-LTA. Reaching B-T from a finished B-B is how rades builds `BT/1` to `BT/4` anyway.

**Negative cases.** `NB/1` to `NB/4` lack a mandatory property: rades must be unable to create them. `BBN/1`, `2`, `7`, `8` and `BTN/1`, `2`, `9` are tampered copies; the rest need trust decisions, so M13.

**What no case covers**: co-signatures, detached countersignatures, `ds:Manifest`, `AllDataObjectsTimeStamp` at B-T, `SignaturePolicyImplied`, and every packaging as such. TS 119 134-4 §5 and §6 have the assertions for the matrix.

## Recommendation

1. **Write only what T2 allows.** XAdES options of their own, with the old and the `*` properties impossible to express. Old forms are read, not created.
2. **Fixed skeleton**: `KeyInfo` with one `X509Data`; one `ds:Object` with `QualifyingProperties`; `Id` on `Signature`, `SignatureValue`, `SignedProperties` and every data reference; `SignedProperties` as the last reference. Generated `Id` values are reproducible and are checked against those in the document.
3. **Always an explicit canonicalization, without comments**, as the last transform of every reference that ends in a node-set, the `SignedProperties` one included, and in every time stamp. Exclusive C14N as the default, since it survives a change of context; #239 has the last word on cost.
4. **The four packagings, several references and a manifest one level deep**, with a mandatory MIME type for each object. A manifest gets one `DataObjectFormat` and so does each reference inside it. The caller passes the bytes of detached content: rades never dereferences an external URI.
5. **Transforms written**: enveloped-signature, base64, canonicalization, and one fixed filter that excludes every `ds:Signature`. No caller-supplied XPath and no XSLT.
6. **The caller chooses between two enveloped forms**: alone (enveloped-signature) or open to co-signatures (the filter). Co-signing or adding an unsigned property is refused when a reference of another signature covers the place that changes, or when rades cannot tell.
7. **Both countersignatures**, always XAdES baseline and with `Type="…#CountersignedSignature"` also in the enveloped one. The detached one only in the same document. If the target has no `SignatureValue/@Id`, refuse.
8. **Content time stamps on the pending signature**, as in PAdES (ADR-0002): rades gives the imprint, the token changes the data to sign. One token per property in all three kinds.
9. **Algorithms by the table of §6**: PSS without parameters, ECDSA converted from DER to `r ‖ s`, and an error for RSA PKCS#1 v1.5 with SHA-3. PSS with parameters is read.
10. **`CommitmentType` needs its URI** next to the OID, and a way to hold a URI that has no OID. It is shared with CAdES and PAdES, so the spec has to announce the change.
11. **Explicit policies only**, with the hash. An implied policy is read, not created, as in CAdES.
12. **Tests**: the 21 cases but `BB/6`, `BB/8` and `BB/9`, excluded by name; `BB/13` and `BT/4` with a claimed role, noting the difference; the four `AUG` excluded with B-LTA. Our own cases for what TS 119 134-2 does not cover, and a matrix with T2 first and TS 119 134-4 next.

### Alternatives rejected

| Alternative | Why not |
| --- | --- |
| Sign `KeyInfo` by default | No requirement: `SigningCertificateV2` already binds the certificate, and it would need a `DataObjectFormat` of its own |
| `IssuerSerialV2` in `SigningCertificateV2` | T2 (j), should not |
| Leave the canonicalization out of the transforms | Legal, but the digest falls back to C14N 1.0 and the time stamp input can differ from it |
| Always exclude every signature in an enveloped one | It leaves unprotected, in silence, the signatures that were part of the content |
| Only the enveloped-signature transform | A second enveloped signature would always break the first |
| XPath 1.0 for the exclusion | DSIG §6.1 prefers Filter 2.0. To be revisited if #239 or #237 show that verifiers reject it |
| Co-sign and warn | It would hand over a file with a broken signature |
| Add an `Id` to a foreign `SignatureValue` | It can break its time stamps and countersignatures, and it changes bytes that are not ours |
| Plain XMLDSig countersignatures | EN allows them; the map leaves plain XMLDSig out |
| `rsa-pss` with explicit parameters | Same parameters, more XML |
| ECDSA values in DER | Invalid against DSIG §6.4.3 |
| Several tokens in one content time stamp | Allowed, but several properties say the same (note 10) |
| `SignaturePolicyImplied` | Allowed, but it excludes the store and no case asks for it |
| `QualifyingPropertiesReference` | Forbidden at baseline (§6.3) |

### For the maintainer

- **"Shall be supported" in (d) and (g)** covers XSLT, arbitrary XPath and the OOXML transform. Decoding a foreign signature without recomputing its references needs none of them, so this only bites in M13 and when rades has to tell whether a reference covers a change. The recommendation does not support them, and the matrix has to say so.
- **Default of the enveloped form**: alone protects more; open to co-signatures breaks less. The text does not decide it.
- **Implied policy**: EN allows it and the recommendation leaves it out.
- **`DataObjectFormat` with a manifest**: writing both sets is the safe reading, to be confirmed with the conformance checker.

### UNVERIFIED

- How the ETSI conformance checker and DSS treat the points above; DSS is #237.
- Whether the TS 119 312 URIs for EdDSA or those of RFC 9231 are the intended ones, and the errata of RFC 9231, which the RFC Editor's site did not return in a readable form.
- The rules of C14N and XPath Filter 2.0 beyond the passages quoted (#239).

## Sources

- [EN 319 132-1 V1.3.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf) and its schemas, [1.3.2](https://forge.etsi.org/rep/esi/x19_13201_XAdES/raw/v1.3.1/1913201-XAdES01903v132.xsd) and [1.4.1](https://forge.etsi.org/rep/esi/x19_13201_XAdES/raw/v1.3.1/1913201-XAdES01903v141.xsd)
- [TS 119 134-2 V1.1.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11913402/01.01.01_60/ts_11913402v010101p.pdf) and [TS 119 134-4 V1.1.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11913404/01.01.01_60/ts_11913404v010101p.pdf)
- [TS 119 312 V2.1.1](https://www.etsi.org/deliver/etsi_ts/119300_119399/119312/02.01.01_60/ts_119312v020101p.pdf) and [TS 119 172-1 V1.1.1](https://www.etsi.org/deliver/etsi_ts/119100_119199/11917201/01.01.01_60/ts_11917201v010101p.pdf), Annex B
- [XMLDSig 1.1](https://www.w3.org/TR/xmldsig-core1/) and [XPath Filter 2.0](https://www.w3.org/TR/xmldsig-filter2/)
- [RFC 9231](https://www.rfc-editor.org/rfc/rfc9231) and [RFC 6931](https://www.rfc-editor.org/rfc/rfc6931)
- EN 319 122-1 V1.3.1 §5.2.9.1, as recorded in [`cades-bb-matrix.md`](../cades-bb-matrix.md), and EN 319 142-1 V1.2.1 §6.3, as recorded in the research of #124; neither was read again
