# DSS's XAdES cases and files: coverage and XML constructs

Resolves [#237](https://github.com/sgomez/rades/issues/237). Measured 2026-12-16 on a checkout of DSS at tag 6.5.1, the version the oracles use.

DSS is LGPL and its files may hold real certificates, so this note has totals, reasons and cases in our own words only. Its files are not named here.

## Method

- **Main corpus**: every tracked file under `src/test/resources` of `dss-xades` whose first character is `<`. That is 250 files, **246 distinct** by SHA-256: 242 `.xml` and 4 markup files with another extension. Every figure counts distinct files of this corpus unless it says otherwise.
- **Other modules**: see [below](#other-modules). Counted apart, because most are trusted lists repeating one shape.
- **Parsers**: expat for what a tree loses (declaration, DOCTYPE, entities, comments, CDATA) and libxml2, with entities unresolved and no network, for the rest. Each `ds:Signature` element is one signature, so a countersignature counts as one. Properties of a nested countersignature are not counted for its parent.
- **Packaging** comes from where each `ds:Reference` of `ds:SignedInfo` points, leaving out signed properties and `ds:KeyInfo`.
- **Check**: Apache Santuario 3.0.5 (DSS uses 3.0.6) recomputed the same-document references and the signature values, with DOCTYPE forbidden. External references were not resolved, no certificate was judged and DSS itself was not run.
- **Cases**: the 729 Java files of `dss-xades/src/test`, sorted by hand from name, level, packaging, parameters and expected errors. A file with several cases counts once, by its main purpose.
- **Line endings**: DSS's `.gitattributes` normalizes them, so the count of CRLF files says nothing about the originals.

## Files by construct

194 of the 246 have a signature. The other 52 are input documents, evidence records, policies and the one file that does not parse.

| Construct | Files of 246 | Notes |
| --- | --- | --- |
| UTF-8 declared | 233 | any letter case |
| No encoding declared | 8 | 7 of them with no XML declaration |
| ISO-8859-1 / ISO-8859-2 | 3 / 2 | the 3 signed ones hold only ASCII bytes |
| UTF-16 | 0 | |
| UTF-8 byte order mark | 15 | 6 signed |
| DOCTYPE | 1 | signed; an attack that declares and uses an external entity |
| CDATA section | 0 | |
| Numeric character references | 5 | all signed, all for a carriage return |
| Comments | 21 | 7 signed; 5 inside a `ds:Signature`, none in `ds:SignedInfo` |
| Processing instructions | 1 | not signed, before the root |
| Not well formed | 1 | on purpose |

**Namespaces.** 19 files bind one prefix to several URIs, 21 bind one URI to several prefixes and 3 undo the default namespace with `xmlns=""`. No namespace URI is relative. `ds:Signature` uses the prefix `ds` in 201 signatures, `dsig` in 8 and none in 7. No ancestor of a signature has an `xml:` attribute, so C14N 1.0 and 1.1 never differ here for that reason.

**Identifiers.** References reach elements by `Id`, and by lower-case `id` in 2 signatures. Four files repeat an identifier; in two of them a reference points at the repeated one.

**Size.** The median is 13 KB, the largest 14.6 MB, 8 pass 1 MB and the deepest has 21 levels. One has a text node over libxml2's default limit of 10 MB.

## Signatures

216 signatures in 194 files: 204 at the top and 12 countersignatures.

| Top-level signatures in a file | Files |
| --- | --- |
| 1 | 185 |
| 2 | 8 |
| 3 | 1 |

The 12 countersignatures are in 11 files, all inside `xades:CounterSignature`. 110 signatures are the root of their file.

### Packaging

| Packaging | Signatures of 204 |
| --- | --- |
| Enveloping | 74 |
| Enveloped | 65 |
| Detached | 30 |
| Through a `ds:Manifest` | 12 |
| Internally detached | 10 |
| Mixed | 7 |
| Not classifiable | 6: unresolved (3), ambiguous (1) or missing (1) reference, and one whose empty URI points at the signature itself |

- **References in `ds:SignedInfo`**: 2 in 175 signatures, 1 to 5 in 214, and 501 and 901 in two stress files.
- **`ds:Manifest`**: 14 signatures, one file each, with 1 to 23 references.
- **URI forms**: `#id`, empty (65 signatures), external (26), absent (5), `#xpointer(/)` (5) and `#xpointer(id(...))` (1).
- **Signed `ds:KeyInfo`**: 18 signatures.

### Canonicalization

| Algorithm | Of `ds:SignedInfo` | Anywhere in the signature |
| --- | --- | --- |
| Exclusive 1.0 | 171 | 182 |
| Inclusive 1.0 | 41 | 51 |
| Inclusive 1.0 with comments | 2 | 2 |
| Inclusive 1.1 | 1 | 4 |
| Inclusive 1.1 with comments | 1 | 1 |

*Anywhere* adds the transforms and the time stamps, so a signature can be in several rows. Exclusive with comments does not appear. One signature uses an `InclusiveNamespaces` prefix list. In 11 of the 45 with an inclusive `ds:SignedInfo` the signature inherits namespaces from its ancestors. 48 signatures have a same-document reference with no canonicalization among its transforms and no base64, so the implicit inclusive C14N 1.0 applies.

### Transforms

| Transform | Signatures | Files |
| --- | --- | --- |
| Exclusive C14N 1.0 | 170 | 152 |
| base64 | 75 | 74 |
| `enveloped-signature` | 44 | 42 |
| XPath Filter 2.0 | 30 | 24 |
| Inclusive C14N 1.0 | 20 | 20 |
| XPath 1.0 | 10 | 8 |
| Inclusive C14N 1.1 | 3 | 3 |
| Office Open XML relationships | 1 | 1 |

XSLT does not appear. Of the 40 signatures with an XPath transform, **36 only say "leave out the signatures"**, in five spellings:

| Transform | Expression | Uses |
| --- | --- | --- |
| Filter 2.0, subtract | `/descendant::ds:Signature` | 20 |
| Filter 2.0, subtract | `/*/ds:Signature` | 5 |
| Filter 2.0, subtract | the first one, comparing `name()` | 1 |
| XPath 1.0 | `not(ancestor-or-self::ds:Signature)` | 8 |
| XPath 1.0 | the same with the prefix `dsig` | 2 |

The other 4 signatures, one file each, select by identifier, path or element name.

### Algorithms

`ds:SignatureMethod`: RSA with SHA-256 (172), SHA-1 (19) and SHA-512 (16), RSA-PSS with SHA-256 (5), ECDSA with SHA-256 (3) and one invalid identifier. References: SHA-256, SHA-512 and SHA-1 (22 signatures), and one invalid identifier.

### Damaged or altered

Santuario read 214 signatures; the other 2 are in the file with a DOCTYPE.

| Result | Signatures |
| --- | --- |
| Value and every same-document reference match | 187; 25 of them also have external references, not checked |
| Value matches, some reference fails | 9 |
| Value does not match | 13 |
| No usable key inside | 4 |
| Unknown signature algorithm | 1 |

Most of the 27 that fail are altered on purpose, but not all were traced to their test. All 27 are in well-formed files: damage here is in what the signature says, not in the XML.

## XAdES namespace and generation

| Namespace of `QualifyingProperties` | Generation | Signatures | Files |
| --- | --- | --- | --- |
| 1.3.2 | V2 | 137 | 121 |
| 1.3.2 | v1 | 72 | 67 |
| 1.2.2 | v1 | 2 | 2 |
| 1.1.1 | v1 | 2 | 2 |
| XMLDSig's own, by mistake | v1 | 1 | 1 |
| None: plain XMLDSig | | 2 | 2 |

Generation is whether the signature has `SigningCertificateV2`, `SignerRoleV2` or `SignatureProductionPlaceV2`, or their v1 forms. No signature mixes both. 56 signed files also declare 1.4.1, which only adds unsigned properties.

| Property | v1 | V2 |
| --- | --- | --- |
| Signing certificate | 77 | 137 |
| Production place | 17 | 3 |
| Signer role | 10 | 2 |

By the unsigned properties present, 116 signatures have none of a higher level, 11 have only a signature time stamp, and 89 carry validation data or archive time stamps. 16 have a content time stamp, 2 of them `IndividualDataObjectsTimeStamp`. 5 signatures with properties have no `SigningTime`.

## Other modules

Looked for in every module: files under `src/test/resources` that name the XMLDSig namespace, and the XML under `META-INF/` of the ZIP containers of the three ASiC modules. 300 more distinct files, with 213 signatures in 203 of them; the rest are unsigned lists and ASiC manifests.

- Most are trusted lists: one enveloped signature, exclusive C14N, `enveloped-signature`.
- All have the 1.3.2 namespace (112 v1, 97 V2) but 4 plain XMLDSig. None has 1.1.1 or 1.2.2.
- 8 are not well formed and one is an entity expansion attack.
- In 2 files with two signatures each, both signatures use the same identifiers, so `#id` is ambiguous.
- No transform or canonicalization is new.

They confirm the main corpus and add two rows to the tests: entity expansion and identifiers repeated between signatures.

## Creation cases

Of the 729 Java files, 343 are of signing and 102 of augmentation. The other 284 are validation (235), adding evidence records (22) and unit tests of parameters, levels and trusted lists (27).

| Reason | Signing | Augmentation |
| --- | --- | --- |
| **In scope, B-B or B-T** | **134** | **9** |
| B-LT, B-LTA and the old C, X, XL and A | 113 | 86 |
| Validation: trust, revocation, policy checks, names of detached files | 37 | 1 |
| DSS internals: base classes, parameter reuse, identifiers, token API, pretty printing | 31 | 5 |
| Arbitrary XPath or XSLT written by the caller | 10 | 0 |
| Algorithms rades lacks: DSA, plain ECDSA, EdDSA, RIPEMD-160 | 6 | 0 |
| Not XAdES baseline: no properties or no certificate | 5 | 0 |
| Creating old forms: 1.1.1 or v1 properties | 4 | 0 |
| Evidence records | 3 | 1 |
| Total | 343 | 102 |

Two things of B-B are only tested at B-LTA: signed assertions and an empty namespace prefix. Our cases take them at B-B.

### In scope

- **Packaging**: enveloped, enveloping (base64 or embedded XML), detached and internally detached; one document or several; detached from a digest alone, with no name or with special characters in it.
- **References**: the whole document by empty URI, `#id` or `#xpointer(/)`; one element by identifier; several references; a reference with no transform; base64 alone, refused when combined with others or with another packaging.
- **`ds:Manifest`**: built from documents or from digests, given by the caller, several in one signature, inside an enveloped signature. With no `Id`, an error.
- **Canonicalization**: every combination of method for `ds:SignedInfo`, signed properties, `ds:KeyInfo` and references. Input with comments.
- **Where the signature goes**: last child by default; first child or after a given element; after the root or at an element that does not exist, which must fail.
- **Input**: no XML declaration, a byte order mark, ISO-8859-1, a style sheet instruction, an empty identifier; not XML, which must fail when enveloped.
- **Properties**: data object formats (default, custom, wrong encoding or media type), commitment types with qualifiers and per document, signature policy (explicit, implied, with qualifiers, with its store), content time stamps over all or some objects and several at once.
- **`ds:KeyInfo`**: signed or not, with the chain or only the signing certificate. Extra `ds:Object`.
- **Two phases**: the signed properties go out, the value comes back later. An ECDSA value that arrives in the other encoding (raw or DER).
- **Several signatures**: co-signatures enveloped and internally detached, two equal ones that must be told apart, a second one on a child or a parent of what the first covers.
- **Countersignatures**: over enveloped, enveloping and detached signatures, two over one signature, nested, and at B-T.
- **B-T**: at signing, over a detached digest, with a SHA-1 imprint. By augmentation: from B, adding a second time stamp, with custom prefixes, several TSAs, the TSA failing or answering with an error, a file with no signature and one with plain XMLDSig, which must fail.

Unlike PAdES, DSS adds a **signature time stamp** to a finished XAdES signature, so it is an oracle for our augmentation to T.

### Co-signing an enveloped signature

By default DSS's enveloped signature removes **every** `ds:Signature` with Filter 2.0 instead of using `enveloped-signature`, which removes only its own. The reason is co-signing: a second signature inside what the first covers breaks a first one made with `enveloped-signature`. DSS refuses to add it, with an error.

## Recommendation

### XML reader

1. UTF-8, with or without byte order mark, and ISO-8859-1. Any other declared encoding is accepted only if every byte is ASCII and the encoding extends ASCII; if not, an error that names it.
2. **A DOCTYPE is an error**, before any entity is read. DSS forbids it too. Only the five predefined entities and numeric references remain.
3. Full namespaces: rebound prefixes, undeclared default, any prefix for `ds` and `xades`.
4. Comments, processing instructions and CDATA read and kept: canonicalization needs them, though the corpus hardly has them.
5. Identifiers `Id`, `ID`, `id` and `xml:id`. A reference to a repeated one is an error of that reference, never a guess.
6. Not well formed is an error, with no repair. Limits on depth, not on text size.

This opens 244 of the 246 files and 193 of the 194 signed ones: all but the malformed one and the attack.

### Canonicalization and transforms

- **C14N**: inclusive 1.0, inclusive 1.1 and exclusive 1.0, with and without comments, and `InclusiveNamespaces`. All six to read; what is created is for #236 to settle.
- **Transforms to read**: canonicalization, base64, `enveloped-signature` and the XPath spellings above, recognized by their meaning once the prefix is resolved. No XPath engine.
- This covers **209 of the 214** signatures in files that open. The other 5 are still listed, with their properties, and the reference is reported as not checkable, with the name of its transform.
- **To create an enveloped signature**, remove all signatures with Filter 2.0 as DSS does, provided #236 finds no objection. Adding one inside what an earlier `enveloped-signature` covers is an error.

### Namespaces and properties

| Found | Treatment |
| --- | --- |
| 1.3.2 with V2 properties | read, and the only one created |
| 1.3.2 with v1 properties | read, and reported as v1. A third of the corpus, and more than half of the signatures in other modules |
| 1.4.1 | read what B-B and B-T need; list the rest by name with its raw bytes |
| 1.1.1, 1.2.2, any other | list the signature and its namespace, with the properties raw |
| No qualifying properties | list as XMLDSig, never as XAdES |

An existing signature is never lost in silence, nor rejected for its namespace.

### Our own cases

Files built by our tests with `tests/pki`, crossing these axes instead of copying DSS's list:

1. Packaging by number of documents by embedded form, at B-B and B-T.
2. Each canonicalization over input with rebound prefixes, `xmlns=""`, comments, instructions, CDATA, carriage returns and `xml:` attributes on an ancestor. The last is absent from DSS's files.
3. Input: each encoding, byte order mark, no declaration, large text.
4. Sequences: co-signature on each packaging, countersignature on each and nested, B then T, and T then a countersignature. Bytes that are not ours stay the same.
5. One bad file per reason: DOCTYPE, entity expansion, malformed, unresolved and repeated identifier, unknown transform, unknown digest.

For the trial, DSS's files are read from the checkout. The numbers to beat are 244 files opened and 187 signatures whose value and same-document references match.

### Alternatives rejected

| Alternative | Why not |
| --- | --- |
| Exclusive C14N only | 45 signatures canonicalize `ds:SignedInfo` with an inclusive method, and 48 need the implicit one |
| `enveloped-signature` and no XPath at all | leaves 40 signatures uncheckable instead of 4 |
| A full XPath 1.0 engine | it gains 4 signatures in exchange for a language that runs expressions from hostile files |
| XSLT | no file uses it; one test does |
| Accept a DOCTYPE without external entities | the only one in the corpus is an attack |
| V2 properties only | loses the 72 signatures with v1 under 1.3.2, against the map's decision to read old forms |
| Decode 1.1.1 and 1.2.2 from the first version | 4 of 429 signatures, with a structure of their own |
| Repair malformed files | it gains 1 file, broken on purpose |
| Resolve a repeated identifier to the first match | it is how signature wrapping works |
| Recreate DSS's cases one by one | many repeat a case by level or packaging, and none crosses canonicalization with difficult input |

## Left for the maintainer

- **1.2.2**: 2 files do not justify it, but the Spanish administration's policy admits that namespace. Whether rades decodes it depends on #238 and #240.
- **UTF-16**: XML 1.0 requires every processor to accept it and no file here uses it. Support it, or refuse it by name?
- **Choosing the place of an enveloped signature**: DSS takes an XPath expression. The facts ask for the place, not for the language; an identifier would avoid the engine on the way in as well.

## Sources

- DSS 6.5.1, `dss-xades/src/test` and the test resources of the other modules. Behaviour read in `src/main`: `ReferenceBuilder` (default references), `XPath2FilterEnvelopedSignatureTransform`, `XPathPlacementSignatureBuilder` (refused co-signature), `XAdESLevelBaselineT` (augmentation to T), `ReferenceVerifier` (base64 rules), `XAdESNamespace`; and `DocumentBuilderFactoryBuilder` of `dss-xml-common` (DOCTYPE). Santuario's version, from the root `pom.xml`.
- [XML 1.0](https://www.w3.org/TR/xml/) §2.8, §4.3.3; [XMLDSig 1.1](https://www.w3.org/TR/xmldsig-core1/) §4.4.3.2 and §6.6; [XPath Filter 2.0](https://www.w3.org/TR/xmldsig-filter2/).
- The Spanish policy, through [the standards inventory](ades-standards-inventory.md).
