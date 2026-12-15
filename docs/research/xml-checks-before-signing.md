# What to check in an XML before signing it

Research for [#241](https://github.com/sgomez/rades/issues/241), read on 2026-12-16. Sources are listed [at the end](#sources); **UNVERIFIED** marks what was not read in its source or tested. "Error", "fact" and "nothing" mean: rades refuses to sign, rades tells the caller, rades does neither.

## Answer

rades refuses an XML in three cases: two conforming readers could see different content in it, it passes a fixed limit, or the addition would change what an earlier signature covers. The rest is a fact for the caller or belongs to M13.

Keeping every byte that is not ours is needed but not enough. In a PDF an appended revision leaves the earlier signatures alone; in XML an enveloped signature over the whole document covers everything except **itself** (XMLDSig §6.6.4). A second signature beside it breaks it without touching one of its bytes. So rades needs a check that PAdES does not: compare what each earlier reference covers before and after the addition.

## Checks

None of these verifies a signature. All run in phase 1.

### The file

| # | Check | Harm prevented | Source | Result |
| --- | --- | --- | --- | --- |
| 1 | Not well-formed, or not namespace-well-formed (undeclared prefix, repeated attribute) | Guessing the content, as with a damaged PDF | XML §1.2, "fatal error"; Names §7 | **Error** |
| 2 | Any `<!DOCTYPE` | See [DTD](#dtd) | XML §5.1; C14N §1.3; XMLDSig §3.1, §7.1 | **Error** |
| 3 | A version other than `1.0` | C14N 1.1 "is not defined for XML 1.1"; 1.1 has other line ends and characters | C14N 1.1, Status; C14N §4.1; XML 1.1 §2.11 | **Error** |
| 4 | Encoding unsupported, contradicted by the byte order mark, or with illegal bytes; UTF-16 without its mark | Two readings of the same bytes | XML §4.3.3 | **Error** |
| 5 | A relative namespace URI | Canonicalization "MUST report an operation failure" | C14N §2.1; Names §2.2 | **Error** |
| 6 | A fixed limit is passed | Exhausting memory, time or stack | See [Limits](#limits) | **Error** |
| 7 | Content not in Unicode NFC | None for us: no C14N normalizes it | XMLDSig §7 recommends it | Nothing: keep the bytes |

### The target and its `Id`

| # | Check | Harm prevented | Source | Result |
| --- | --- | --- | --- | --- |
| 8 | The element to sign is missing, or more than one carries that `Id` | Signing one element while the verifier finds another | XML §3.3.1, VC: ID; xml:id §4 | **Error** |
| 9 | The element to sign has no `Id`, or its value is not an NCName | Adding an attribute changes bytes that are not ours; a shorthand pointer needs a name. Also the `ds:SignatureValue` of a countersignature's target | xml:id §4; XMLDSig §4.4.3.3 | **Error** |
| 10 | An `Id` that rades would create already exists in the file | A collision makes our references, and maybe earlier ones, ambiguous | XMLDSig §2 | **Error**, unless #243 derives another value |
| 11 | Repeated `Id` values that no reference uses | None: `id="1"` is often a database key, not an XML ID | — | **Fact** |
| 12 | What each new reference covers: whole document or the path of an element | A signer who believes that all of it is signed | XMLDSig §8.1.1, §8.1.3; EN 319 102-1 §4.3.2.4.3 | **Fact** |

### Earlier signatures

| # | Check | Harm prevented | Source | Result |
| --- | --- | --- | --- | --- |
| 13 | The addition changes what an earlier reference covers, also inside a signed `ds:Manifest` | Breaking someone else's signature | XMLDSig §6.6.4, §4.4.3.3 | **Error** |
| 14 | The addition falls within what an earlier reference may cover, and a transform of it cannot be evaluated | The same, unseen | — | **Error** naming the algorithm |
| 15 | The target of a countersignature or time stamp holds an archive time stamp that the addition would change | "would make the verification of such time-stamp fail" | EN 319 132-1 §5.2.7.2, §5.5.2 | **Error** |
| 16 | Each signature: place, references, transforms, XAdES or plain XMLDSig, countersigned target | The caller not knowing what is there | EN 319 102-1 §4.3.2.4.1 | **Fact** |
| 17 | An earlier reference that is ambiguous, unresolved or points outside the file | Trusting a signature that may not cover what it seems | Best Practices 8 and 14 | **Fact**; never fetched |
| 18 | Content that no earlier signature covers | Signing on top of what earlier signers did not see | XMLDSig §8.1.1 | **Fact**, from row 16 |

### Checks left out

| Check | Harm | Why not |
| --- | --- | --- |
| Signature wrapping | A verifier accepts the signature of one element and its application reads another | The attack comes after signing and lives between the verifier and the application ([Somorovsky] §1). Rows 8, 10 and 12 remove what a signer can remove. M13 |
| Earlier signatures are valid | Building on a broken document | M13. EN 319 102-1 §4.3.2.4.1 asks it of the driving application, which is the caller |
| Style sheets, XInclude, `xsi:schemaLocation` and other links | What is shown differs from what is signed (XMLDSig §8.1.3) | Their meaning belongs to the application. rades signs them as nodes and follows none. Caller |
| Comments | Canonicalization without comments leaves them unsigned | Normal; the documentation says it |
| Schema validity | Values changed by a validator | Best Practice 24: do not rely on one |
| Verifiers of other files | A detached signature elsewhere covers this file's bytes, and any addition breaks it | Cannot be seen from here; the documentation says it |

## Details that change the implementation

### DTD

The risk is not only expansion and external entities. A DTD makes the signed content depend on the reader:

- A non-validating processor must use the internal subset, but need not read the external one (XML §5.1). Canonicalization must add default attributes as a validating processor would (C14N §2.1). Tested: `xmllint` 2.15 and `lxml` canonicalize `<!DOCTYPE r [<!ATTLIST r d CDATA "v">]><r/>` without `d`, unless told to load defaults. The signature would depend on an option of the verifier.
- Declared types change the normalization of attribute values (XML §3.3.3) and decide which attributes are an ID (§3.3.1).
- The canonical form has no DOCTYPE, so **no signature over nodes covers it**. It can be changed after signing to declare other IDs.

Reading only the "harmless" part needs a DTD parser and still leaves the first point. Refusing is not what a conforming XML processor does, but the engine is private and has a precedent: SOAP "forbid[s] DTDs completely" (xml:id §1). Such a file can still be signed as bytes: detached, or enveloping in base64.

Character references and the five predefined entities need no DTD and are kept as they are.

### Encodings, marks and line ends

- **Our bytes go in the document's encoding.** A UTF-16 file takes UTF-16 in its own byte order. Our names and base64 are ASCII; a role or place with a character the encoding lacks is written as a character reference.
- **Which ones.** UTF-8 and UTF-16 are compulsory for any processor (XML §4.3.3); C14N recommends ISO-8859-1 and makes the rest optional (§2.1). US-ASCII is free. Windows-1252 and ISO-8859-15 depend on the counts of #237 and #238.
- **The mark stays** and nothing goes before it. It is not part of the content (XML §4.3.3), and canonical forms have none (XMLDSig §7).
- **Line ends stay.** The parser turns CRLF and CR into LF before anything else (XML §2.11), so canonical forms do not change. rades writes no line end of its own between its elements and the user's: white space outside our signature is content. A literal `&#xD;` in an earlier signature is data and survives because nothing is serialized again.
- **A reference to raw bytes is different.** With no canonicalization, the mark, the encoding and the line ends are all signed.

### The one edit that is not an insertion

An enveloped signature in `<r/>` needs `<r></r>`. The same happens with an empty `UnsignedSignatureProperties`. The canonical form is identical (C14N §2.3; tested), but a byte that is not ours changes. Recommended: allow exactly this rewrite. The rule becomes "insert only, and expand the empty tag that receives the insertion".

### Namespaces and inherited attributes

- **Never add a declaration or an attribute to an element that is not ours.** Inclusive canonicalization copies ancestor namespaces and `xml:` attributes into every subset (EN 319 132-1 §4.5 NOTE 2; XMLDSig §7.3). Declaring `xmlns:ds` on the root breaks earlier signatures; declaring it on our `ds:Signature` does not.
- **Our own signature inherits too.** Digests and `SignedInfo` must be computed in their final place, after the insertion. Computing them on a separate fragment gives other bytes with inclusive canonicalization.
- **A prefix, not a default namespace**, for `ds:Signature`: an enveloped XML without a namespace would otherwise fall into XMLDSig's (Best Practice 21).
- **Wrapping an existing document** (a co-signature beside an enveloping one, or an internally detached signature) changes the ancestors. A wrapper with no namespace declaration and no `xml:` attribute leaves inclusive forms as they were (tested). But `URI=""` now means the wrapper, and the XML declaration must move. Row 13 decides.
- **Embedding XML in `ds:Object`** drops its declaration and mark, may change its encoding, and adds our prefixes and `Id` values to its context. An XML that already has signatures should go in base64, which keeps its bytes.

### Which attributes count as an `Id`

Without a DTD or schema, only two are certain: `xml:id` (xml:id §4) and the `Id` of the elements that XMLDSig and XAdES define, typed `ID` in their schemas. Nothing makes `Id`, `ID`, `id` or `wsu:Id` on another element an ID; DSS takes any attribute whose local name is `id` in any case.

Recommended: the candidates are `xml:id` and every attribute whose local name is `id`, whatever its case or prefix. That is the widest set a verifier is likely to use, so it is the right one to look for duplicates. Values are compared exactly. A repeated value is an error only if a new reference uses it, or if rades would create it.

For the whole document, `URI=""` is better than the `Id` of the root: it needs no ID and is bound to the position. Shorthand pointers "do not provide adequate protection" in some circumstances ([McIntosh], Conclusion), because the element can be moved.

### Which additions keep earlier signatures

The rule: an addition breaks a reference if it changes the octets that are digested. Tested with `lxml` for the rows marked †.

| What the earlier reference covers | Keeps it | Breaks it |
| --- | --- | --- |
| `URI=""` with `enveloped-signature` † | Unsigned properties or a countersignature **inside that signature**; comments, if its canonicalization omits them | Any signature beside it; white space elsewhere inside the root; a processing instruction anywhere, even after the root |
| `URI=""` or an ancestor, with a filter that removes every `ds:Signature` (`not(ancestor-or-self::ds:Signature)`) † | Signatures anywhere | A line end added next to the new signature |
| `#id` of an element that does not contain the place of insertion | Anything outside it | Declarations or `xml:` attributes on its ancestors, with inclusive canonicalization |
| `#id` of an element that contains it | As in the first two rows | As in the first two rows |
| `#id` of its own `ds:Object` (enveloping) | Its own unsigned properties; anything outside | Moving it under new namespaces, with inclusive canonicalization |
| The `ds:SignatureValue` of another signature (countersignature) | Unsigned properties in either of them | Changing that element |
| A whole earlier `ds:Signature`, by `#id` or within a signed document | Anything outside, as in the rows above | **Any augmentation or countersignature of the covered one** |
| This same file as external bytes | Nothing | Any byte |
| An archive time stamp (EN 319 132-1 §5.5.2.3) | Unsigned properties after it | A new `ds:Object`; a property before it; any change in an earlier countersignature |

Three consequences:

- **A document signed as `URI=""` with only `enveloped-signature` accepts no parallel signature.** DSS and AutoFirma avoid it by creating the first one with the XPath filter of the second row. So the choice is made by the **first** signer, and #242 must decide whether rades creates and reads that one expression, or its XPath Filter 2.0 equivalent. Recognizing it needs no XPath engine.
- **B-T after a second signature can break the second.** If signature 2 covers signature 1, a time stamp in 1 changes 2. ADR-0003 has the same rule for PDF. Time stamp 1 first, then sign 2.
- **The filter has a cost.** It leaves the content of every `ds:Signature` unsigned, including foreign `ds:Object`. Row 18 reports it.

Row 13 needs no model of these cases. Phase 1 already has both trees: canonicalize each earlier reference, and each earlier `SignedInfo`, before and after, and compare. `SignatureValue` and the final digests of ours are not known yet, but they only matter if our signature is covered, and then the comparison has already failed. Not comparing with `DigestValue` keeps it out of validation. If a transform is unsupported, look only at the place: an insertion outside the subtree of the reference is safe when it is a same-document `#id`; otherwise row 14.

### Limits

No standard read gives figures; Best Practices 5, 7 and 9 only say to limit. These are proposals for the trial (#244), all fixed as in ADR-0003:

| Limit | Proposal | Reason |
| --- | --- | --- |
| File size | 64 MiB | The reading limit of the PDF engine |
| Element depth | 100 | Default of JDK 25, so a deeper file fails in Java verifiers; `libxml2` stops at 256 (tested) |
| Attributes and declarations in one element | 200 | Default of JDK 25 |
| Octets canonicalized in one operation | 256 MiB | Covers many references to one large tree, and namespaces repeated by exclusive canonicalization |
| References, with those of `ds:Manifest` | 1,000 | No reference found |
| Transforms in one reference | 8 | Best Practice 9 |

The tree must be walked without recursion, or the depth limit has to fit the smallest stack of the platforms. `RetrievalMethod` is never followed, so it cannot loop (Best Practice 7).

## What the others do

| Case | DSS 6.5.1 | AutoFirma (`b4fe147c3`) |
| --- | --- | --- |
| DOCTYPE | Refused by the parser | Accepted; external access off and secure processing on |
| `Id` candidates | Local name `id`, any case; the first one in each element | `Id` of the root, taken as the target if present |
| Repeated `Id` | Looked for when validating; not found in the signing path | No check found |
| Enveloped transform | The XPath filter by default (cookbook) | `enveloped-signature`, canonicalization and the XPath filter, except in FacturaE |
| Addition that breaks an earlier signature | Enveloped and internally detached: error if an earlier reference covers the place and has `enveloped-signature`. Countersigning: error if a time stamp of the master signature covers the target. Augmenting under a second signature: no check found | No check found |
| Writing | Both build a DOM and serialize it again | |

"No check found" means that a search of the signing code gave nothing. rFirma is in #238.

**DSS's check is not exact.** It looks at one transform of the earlier reference, so it refuses to co-sign AutoFirma's default, which has `enveloped-signature` **and** the filter and would not break. It also lets through a reference with neither. Comparing the octets gets both right.

## Recommendation

1. **Errors**: rows 1 to 6, 8 to 10 and 13 to 15, one typed variant each, before any data to sign comes out. No option turns them off.
2. **Facts**: rows 11, 12 and 16 to 18, on the type that reads an XML. They are data: rades never says "suspicious" or "valid".
3. **Insert only**, in the document's encoding, with no white space outside our elements, no change to a foreign start tag, and the empty-tag expansion as the one exception.
4. **The same check for every operation**: co-signing, countersigning and augmenting to B-T, not only the first signature.
5. **No DTD, no XML 1.1, no network, no file access.** External data comes from the caller as bytes.
6. **Wrapping is a named exclusion.** The documentation tells the caller to prefer `URI=""` and to show what each reference covers.

### Alternatives rejected

- **Parsing the internal DTD subset with expansion limits.** More code, and the signature still depends on how each verifier treats defaults.
- **Ignoring the DOCTYPE and going on.** rades would sign content that a conforming reader does not see.
- **Serializing the document again**, as DSS and AutoFirma do. It changes bytes the user owns and breaks signatures over raw bytes.
- **Refusing any file that is already signed.** Co-signing and countersigning are in scope.
- **Adding the signature and only reporting the break.** A caller that does not look destroys someone else's signature. #128 rejected the same for PDF.
- **Turning a parallel signature into a countersignature with extra references** when row 13 fires. EN 319 132-1 §5.2.7.2 allows those references, but it says something else about the signer. The caller must ask for it.
- **Adding an `Id` to the user's element.** It changes a foreign start tag and any signature that covers it.
- **Any repeated `Id` as an error.** It refuses honest files whose `id` is not an XML ID.
- **Only `xml:id` and the schema-typed `Id` as candidates.** Strictly right, but it misses duplicates that DSS would see.
- **Limits as options.** Same reason as ADR-0003.

### For the maintainer

1. **Should every DOCTYPE be an error**, even `<!DOCTYPE name>` alone? Recommended: yes, and look again only if #237 or #238 find real files that need it.
2. **Should row 14 be an error or a fact?** Recommended: error; the cost of being wrong is someone else's signature. It refuses co-signing some foreign files with XSLT or free XPath.
3. **Is expanding `<r/>` compatible with "keeps every byte that is not ours"?** Recommended: yes, as a written exception. The alternative is to refuse an empty root.
4. **Encodings beyond UTF-8, UTF-16, US-ASCII and ISO-8859-1**: wait for the counts of #237.

## Sources

- [XML]: XML 1.0, fifth edition: §1.2, §2.11, §3.3.1, §3.3.3, §4.3.3, §5.1. [XML 1.1], second edition: §2.11.
- [Names]: Namespaces in XML 1.0, third edition: §2.2, §7.
- [xml:id]: §1, §4.
- [C14N] 1.0: §1.3, §2.1, §2.3, §4.1. [C14N 1.1]: Status.
- [XMLDSig] 1.1: §2, §3.1, §4.4.3, §6.6.4, §7, §8.1. [Best Practices]: 5, 7 to 9, 14, 21, 24.
- [EN 319 132-1 V1.3.1]: §4.5, §5.2.7, §5.5.2. [EN 319 102-1 V1.4.1]: §4.3.2.4.
- [McIntosh]: McIntosh and Austel, *XML Signature Element Wrapping Attacks and Countermeasures*, IBM Research Report RC23691, 2005.
- [Somorovsky]: Somorovsky, Mayer, Schwenk, Kampmann and Jensen, *On Breaking SAML: Be Whoever You Want to Be*, USENIX Security 2012.
- JDK 25, documentation of the `java.xml` module: processing limits.
- DSS 6.5.1: `DocumentBuilderFactoryBuilder`, `DSSXMLUtils`, `XPathEnvelopedSignatureTransform`, `XPathPlacementSignatureBuilder` and the other signature builders, and the cookbook. Its tests were not read. AutoFirma: `SecureXmlBuilder`, `XAdESSigner`, `XAdESUtil`.
- Tests: own files, `xmllint` and `lxml` with `libxml2` 2.15.2. No other verifier was run.

[XML]: https://www.w3.org/TR/2008/REC-xml-20081126/
[XML 1.1]: https://www.w3.org/TR/2006/REC-xml11-20060816/
[Names]: https://www.w3.org/TR/2009/REC-xml-names-20091208/
[xml:id]: https://www.w3.org/TR/2005/REC-xml-id-20050909/
[C14N]: https://www.w3.org/TR/2001/REC-xml-c14n-20010315
[C14N 1.1]: https://www.w3.org/TR/2008/REC-xml-c14n11-20080502/
[XMLDSig]: https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/
[Best Practices]: https://www.w3.org/TR/2013/NOTE-xmldsig-bestpractices-20130411/
[EN 319 132-1 V1.3.1]: https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf
[EN 319 102-1 V1.4.1]: https://www.etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf
[McIntosh]: https://dominoweb.draco.res.ibm.com/reports/rc23691.pdf
[Somorovsky]: https://www.usenix.org/system/files/conference/usenixsecurity12/sec12-final91-8-23-12.pdf
