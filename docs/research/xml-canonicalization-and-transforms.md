# Canonicalization and transforms: variants, cost and test vectors

Research for [#239](https://github.com/sgomez/rades/issues/239), 2026-12-16. Nothing here is settled until the XAdES spec adopts it.

**UNVERIFIED** marks what was not checked against its source. The main gap is ISO/IEC 29500-2:2021, which the EN cites: its Ecma twin was read instead. Sizes of our own code are estimates, always labelled so.

## Answer in brief

- Write the six canonicalization methods of requirement (d): they are one serializer with three rules for namespaces and `xml:` attributes, plus a comment flag.
- For B-B and B-T, transforms only have to run over the references **rades itself creates**. Base64, enveloped-signature and one fixed "every signature out" filter cover that without an XPath engine.
- A general XPath 1.0 engine is the first expensive piece and can wait for validation (M13). XSLT 1.0 should never be written.
- EN 319 132-1 says XPath, Filter 2.0, XSLT and the OOXML relationship transform "shall be supported". Leaving any out is an exclusion to name, not a reading of the standard.
- Good vectors exist and are reachable. The best set is libxml2's, MIT and free of certificates. Merlin's own archives state no licence.

## 1. What EN 319 132-1 V1.3.1 §6.3 asks

| Req. | Text | Applies to |
| --- | --- | --- |
| d | `CanonicalizationMethod` **shall** be one of the six below; each "shall be supported" | `ds:SignedInfo` |
| e | The generator **should not** use the methods "with comments" | `ds:SignedInfo` |
| f | A transform that is a canonicalization **shall** be one of the same six; "with comments" **should not** be used | `ds:Reference` |
| g | Any other transform **should** be one of six; each "shall be supported" | `ds:Reference` |

- Note 6: support of "with comments" is "for residual interoperability in the signature validation process".
- (g) is a *should* on what a signature contains, so another transform does not break baseline. The "shall be supported" names no subject: generator, validator or both.
- §4.5: a property whose schema has an optional `CanonicalizationMethod` (the time stamp containers, for instance) **shall** include it in a new signature.

XMLDSig 1.1 §6.1 is milder than the EN:

| Algorithm | XMLDSig 1.1 | EN 319 132-1 |
| --- | --- | --- |
| C14N 1.0, 1.1, exclusive, without comments | Required | Shall be supported (d) |
| The same three with comments | Recommended | Shall be supported (d) |
| Base64, enveloped-signature | Required | Shall be supported (g) |
| XPath, XPath Filter 2.0 | Recommended | Shall be supported (g) |
| XSLT | Optional | Shall be supported (g) |
| Relationship transform | Absent | Shall be supported (g) |

### Identifiers

| Algorithm | URI |
| --- | --- |
| C14N 1.0 | `http://www.w3.org/TR/2001/REC-xml-c14n-20010315` |
| C14N 1.1 | `http://www.w3.org/2006/12/xml-c14n11` |
| Exclusive | `http://www.w3.org/2001/10/xml-exc-c14n#` |
| Base64 | `http://www.w3.org/2000/09/xmldsig#base64` |
| Enveloped signature | `http://www.w3.org/2000/09/xmldsig#enveloped-signature` |
| XPath | `http://www.w3.org/TR/1999/REC-xpath-19991116` |
| XPath Filter 2.0 | `http://www.w3.org/2002/06/xmldsig-filter2` |
| XSLT | `http://www.w3.org/TR/1999/REC-xslt-19991116` |
| Relationship | `http://schemas.openxmlformats.org/package/2006/RelationshipTransform` |

With comments: `#WithComments` after the first two, `WithComments` after the third.

**Do not take these from RFC 9231.** Its index (§4.1, §4.2) lists C14N 1.1 as `2006/12/xmlc14n11#` and exclusive C14N as `TR/2001/06/xml-exc-c14n#`. Neither is the identifier that the W3C Recommendations and the EN define. RFC 6931 has the same exclusive URI and a worse `xmlc12n11#`, which RFC 9231 marks as bad. The RFC Editor lists no erratum for RFC 9231.

## 2. The canonicalizations

All three take an octet stream or a node-set and write UTF-8.

### Common to the three

- The document is read as a conforming XML processor would: line ends, attribute value normalization, CDATA, character and entity references ([C14N11] §2.1).
- Fixed escaping, `"` as delimiter, start and end tag pairs, no XML declaration or DTD, line feeds around comments and processing instructions outside the root (§2.3).
- Namespaces sorted by prefix, attributes by namespace URI and then local name, in code point order (§2.2). The prefix is not a sort key for attributes.
- A namespace already written by the nearest output ancestor is not repeated, and `xmlns=""` appears only to undo a default one.
- **A relative namespace URI must be an error** (§2.1). libxml2 does refuse it.

Two requirements weigh on the parser:

- **DTD.** Entities, default attributes and the normalization of typed attributes depend on it, and must be applied "in accordance with the behaviors of a validating XML processor" (§2.1). A reader that refuses DTDs is a partial C14N. Whether to refuse them is [#241](https://github.com/sgomez/rades/issues/241).
- **Encodings.** UTF-8 and UTF-16 are mandatory, ISO-8859-1 recommended, the rest optional (§2.1). Text from a non-Unicode encoding goes through NFC, which Latin-1 already satisfies.

### Where they differ

The difference only shows when the node-set is a part of the document:

| | C14N 1.0 | C14N 1.1 | Exclusive 1.0 |
| --- | --- | --- | --- |
| Ancestors' namespaces on the apex | All in scope | All in scope | Only those visibly used, plus `PrefixList` |
| `xml:lang`, `xml:space` from omitted ancestors | Copied | Copied | Not copied |
| `xml:id` from omitted ancestors | **Copied**, so an `Id` can be duplicated | Not copied | Not copied |
| `xml:base` from omitted ancestors | Copied as is, can be wrong | Joined by a modified RFC 3986 | Not copied |
| Parameter | – | – | `InclusiveNamespaces PrefixList`, with `#default` |
| Same when the signature moves | No | No | Yes |

- For a whole document, 1.0 and 1.1 write the same bytes.
- 1.1 joins `xml:base` only over contiguous omitted elements, keeps leading `../`, and drops an empty result (§2.4). This is its only intricate part.
- A `PrefixList` prefix that never appears is ignored (erratum E08 of [EXC]). "Visibly used" counts only the attributes that are in the node-set (E07).
- **Exclusive leaves out prefixes that appear only inside values.** In `<e:v xsi:type="xs:string">` the binding of `xs` is not signed. The remedies are in [EXC] §1.3: `PrefixList` is one.
- With an inclusive method, `SignedInfo` and `SignedProperties` take the namespaces of the document around them. Their digest can only be computed at their final place in the tree.
- RFC 3741 is the Informational republication of exclusive C14N. The W3C text has later errata, so it is the one to follow.

### Where C14N happens without being asked

If the last transform leaves a node-set, it is turned into octets with **C14N 1.0** (XMLDSig 1.1 §4.4.3.2). §3.1.1 recommends not relying on it and writing the method explicitly, and C14N 1.1 when an inclusive one is wanted.

`URI=""` and `URI="#id"` drop comments before any transform (§4.4.3.3), so "with comments" has no effect there. Only `#xpointer(/)` and `#xpointer(id('…'))` keep them. An octet stream parsed by a transform keeps them too (§6.6.3).

## 3. The transforms

| Transform | Input → output | What it does | Needs |
| --- | --- | --- | --- |
| Base64 | either → octets | Decodes; from a node-set, joins its text nodes first | A decoder that skips white space |
| Enveloped signature | node-set → node-set | Removes the `ds:Signature` that contains it, and no other | Subtree removal |
| XPath | node-set → node-set | Keeps each node for which an expression is true | XPath 1.0, `here()`, any node-set |
| Filter 2.0 | node-set → node-set | Intersects, subtracts or joins the subtrees that expressions select | XPath 1.0, `here()`, subtrees |
| XSLT | octets → octets | Runs a stylesheet | XSLT 1.0 over XPath 1.0 |
| Relationship | octets → XML | Selects and sorts entries of an OOXML `.rels` part | XML reader, ISO/IEC 29500-3 rules |

### Two kinds of node-set

- **Subtrees**: a root, minus some subtrees. Enough for `URI=""`, `#id`, enveloped-signature, canonicalization and Filter 2.0 when its expressions select elements.
- **Any set**: each text, attribute and namespace node in or out on its own. Only XPath, and odd Filter 2.0 expressions, can produce it. XPath gives each element one namespace node per prefix in scope, so this is also where the cost attacks are.

### Several enveloped signatures

Enveloped-signature removes only its own signature. A second enveloped signature added later changes what the first one covered, and breaks it. XMLDSig 1.1 §6.6.3 and [FILTER2] §1 both use this case to justify their transforms. Two fixed expressions solve it:

- XPath: `not(ancestor-or-self::ds:Signature)`
- Filter 2.0, `subtract`: `/descendant::ds:Signature`

Both mean "the document without the subtree of any `ds:Signature`", so rades can **write them and compute them without an XPath engine**. Checked with the JDK on a document with an earlier, nested signature: both gave the same octets and no signature in them, while enveloped-signature kept the earlier one.

§6.1 recommends Filter 2.0 over XPath, and XPath over XSLT.

### XSLT

- XMLDSig 1.1 §6.6.5 states that XSLT implementations "do not produce consistent serializations of their output", so it recommends a canonicalization after it. An engine of ours could follow the standard and still disagree with another.
- The W3C best practices ([BP] §2.1) show it used for denial of service and code execution, and advise: "Consider avoiding XSLT Transforms" (Best Practice 3).
- [BP] §2.1.3 makes the same point, more mildly, for XPath: 100 namespaces on 100 elements cost 100 million operations. Best Practice 5 advises avoiding or limiting it; 9, limiting the number of transforms.

### Relationship transform

- It signs the relationships of an OOXML package. Its input is a part of that ZIP, it lives inside a `ds:Manifest` and a canonicalization must follow ([OPC] §10.5.8.2). It has no use in a standalone XAdES.
- **The EN's clause number is wrong** for the edition it cites. It says §12.2.4.26 of ISO/IEC 29500-2:2021; in the Ecma text of the same year the algorithm is §10.6. That the ISO and Ecma texts are the same is UNVERIFIED.
- The editions disagree. The 4th (§13.2.4.24) compares `Id` and `Type` case-sensitively; the 5th (§10.6) says "Matching is ASCII case-insensitive". The same transform can therefore select different entries.

## 4. When rades needs to run a transform

| Operation at B-B or B-T | Transforms to run |
| --- | --- |
| Sign | Those of the references rades writes |
| Content time stamp | The same: it covers the same references |
| Signature time stamp | None: one canonicalization of `ds:SignatureValue` |
| Countersign | One canonicalization of `ds:SignatureValue`, or the transforms rades writes |
| Add a co-signature | Those of the new signature |
| Read a foreign signature | **None**: they are reported as they are |
| Validate (M13), archive time stamp (B-LTA) | All those of the foreign signature |

This is an inference from the XMLDSig processing model and the map's scope, not a statement of a standard. It is what allows the general XPath engine to wait.

## 5. Cost

Estimates for our code are lines of Rust without tests, blanks or comments. The last column is what others needed, as a check of scale and nothing more: ADR-0001 rules them out as dependencies and as sources.

| Piece | Our estimate | Difficulty | Others |
| --- | --- | --- | --- |
| XML reader with positions and namespaces, no DTD | 900–1,400 | Medium | `roxmltree` 0.21.3: 3,812, DTD entities included |
| Internal DTD subset: entities, default and typed attributes | 400–700 | Medium, main source of attacks | – |
| Subtree node-set | 100–150 | Low | `bergshamra-xml` 0.12.3: 655, whole crate |
| C14N 1.0 and exclusive, with and without comments | 350–500 | Medium | libxml2 `c14n.c`: 2,169 raw lines of C, all variants; `bergshamra-c14n`: 2,346, streaming apart |
| C14N 1.1: `xml:id` and `xml:base` | 120–200 | Medium, edge cases | `inclusive11.rs` is thin over the previous |
| Base64, enveloped-signature, fixed filter | 80–120 | Low | – |
| XPath 1.0 engine with `here()`, `id()` and limits | 2,000–3,000 | High | `sxd-xpath` 0.4.2: 3,049; libxml2 `xpath.c`: 12,153 raw lines of C |
| Any node-set, with namespace nodes, through C14N | 300–400 | High | – |
| XPath and Filter 2.0 transforms over the engine | 100–150 | Low | – |
| Relationship transform | 200–300, plus ISO/IEC 29500-3 | Medium | xmlsec `relationship.c`: 1,492 raw lines of C |
| XSLT 1.0 | 6,000 or more | Very high | libxslt: 34,910 raw lines of C, without EXSLT |

- What B-B and B-T need from this ticket, reader aside, is about **650 to 1,000 lines**. The XPath engine alone triples that.
- A base64 decoder is already in the tree: `base64ct`, from RustCrypto, arrives through `der`. White space has to be removed before it. Making it a direct dependency is a choice for the spec.
- If XPath comes later, Filter 2.0 limited to subtrees is cheaper and safer than XPath: each expression is evaluated once, not once per node ([FILTER2] §3.4).

## 6. Test vectors

Every address was downloaded on 2026-12-16 and answered 200. "Run" is what we executed on it.

| Set | Covers | Cases | Licence | Run |
| --- | --- | --- | --- | --- |
| Examples of [C14N10] §3, [C14N11] §3 | Both inclusive methods | 7 and 8 | W3C document licence | Through libxml2's copies |
| [W3C C14N 1.1 cases][V-W3C] (`c14n11/`) | `xml:lang`, `space`, `id`, `base` | 20, each with input, XPath and output | "W3C liability, trademark and document use rules apply" | libxml2 2.9.14: 20 of 20 |
| [libxml2 `test/c14n`][V-LX] and `result/c14n` | All three; only 1.0 with comments | 76, of which 73 have an output | MIT: "Permission is hereby granted, free of charge, to any person obtaining a copy of this software" | 73 of 73 |
| [merlin-exc-c14n-one][V-M1] | Exclusive, `PrefixList`, comments | 4 references | **None stated** | JDK: 4 of 4 |
| [merlin-iaikTests-two][V-M2] | Exclusive against 1.0 | 8 | **None stated** | JDK: 8 of 8 |
| [merlin-c14n-three][V-M3] | Partial namespace axes, 1.0 and exclusive | 27 | **None stated** | libxml2: 27 of 27; JDK: 24 of 27 |
| [merlin-xpath-filter2-three][V-M4] | Filter 2.0 | 3 | **None stated** | JDK: 3 of 3 |
| [merlin-xmldsig-twenty-three][V-M5] | Base64, XPath, XSLT, enveloped, `xpointer` | 21 references in `signature.xml`, and simpler files | **None stated** | JDK: 18 of 21; the other 3 need old web pages |
| [phaos-xmldsig-three][V-PH] | Base64, XPath, XSLT, enveloped | 28 signature files | **None stated** | Downloaded only |
| [xmlsec `tests/`][V-XS] | Copies of the above, SHA-256 re-signed copies (`*.modern`), **relationship transform**, XSLT | Many | MIT-style, "free of charge"; for the code, silent on the older vectors | Downloaded only |
| [Santuario test resources][V-SA] | Copies of the above and its own | Many | Apache-2.0 | Listed only |
| [libxml2 `test/XPath`][V-LX] | XPath 1.0 | 19 files of expressions | MIT | Not run |
| [Apache `xalan-test`][V-XA] | XPath and XSLT 1.0 | `tests/conf` | Apache-2.0 | Listed only |
| [W3C XML test suite][V-XML] 20130923 | The XML reader | "over 2000 test files" | Mixed. James Clark's part: redistribution only "provided that no modifications of any kind are made to this file" | Downloaded only |

What the runs showed:

- **The JDK disagrees with 3 of merlin's 27** (references 3, 10 and 19; OpenJDK 25.0.5.1). In all three an element stays in the set while its namespace node does not. Rule 3 of [EXC] §3 supports the expected output in 10 and 19, and libxml2 produces it. Santuario, the JDK's origin, keeps its own test over that set (`Y5`) disabled. The JDK is therefore no judge of partial namespace axes. Subtrees never reach that case.
- C14N 1.0 and 1.1 give the same output in 12 of the W3C's 20 cases, and differ in 8.
- **17 of those 20 are plain subtrees**, so they can be tested without an XPath engine. The other three are the `xmlbase-c14n11spec*` cases.
- `xmlbase-c14n11spec3-103` needs care: its XPath does not select the `xml:base` of `a`, yet the expected output has it. IAIK and IBM published the same output.
- 5 of the 8 examples of C14N 1.1 use declarations of an internal DTD, and a sixth has a bare `DOCTYPE`. Without DTD support only adapted versions can be run. Erratum E11-01 corrects the output of example 3.8.
- In the W3C's signed cases, `defCan-3.xml` "did not verify at all" according to xmlsec, which re-signed it. The `c14n11/` outputs are not affected.

### What can be committed

- The W3C document licence (2023) forbids derivatives of its documents except "in software, in supporting materials accompanying software, and in documentation of software", with a notice. Cases adapted from the examples fit there. Whether the 2008 Note's files fall under it or under the [test suite licences][W3C-TS] is UNVERIFIED.
- Merlin's and Phaos's archives came as attachments to a public list, with no permission. **Do not commit them.** Those with signatures also carry third-party certificates.
- libxml2's 73 cases have an input, an expression and an output. Its licence covers "all the files" except where noted, though several come from merlin. Two inputs hold an `X509Certificate` (`test-1` and `test-2`); leave them out.

### Oracles

| Tool | Judges | Limits |
| --- | --- | --- |
| libxml2 (`xmllint --c14n`, `--c14n11`, `--exc-c14n`) | Canonicalization, independent of Java | From the command line, whole documents and always with comments. Subsets need its C API |
| JDK `javax.xml.crypto.dsig` | All the methods and transforms but the relationship one | Same family as Santuario; the 3 cases above |
| `xmlsec1` | The same, over libxml2, and the relationship transform | One more tool in the CI |
| DSS | The whole signature | Already in `just oracles` |

JDK and libxml2 are two unrelated implementations, and the CI already has Java.

## Recommendation

For the XAdES spec:

1. **Implement the six canonicalizations** over one serializer. Offer the three without comments for signing. Read all six.
2. **Use exclusive C14N for `SignedInfo`, `SignedProperties` and the time stamps.** We write that content and it has no prefixes inside values, so nothing is left unsigned, and it survives a move to another document.
3. **Let the caller choose the method for the content**, with C14N 1.1 as the default: it signs every namespace in scope, and XMLDSig recommends it among the inclusive ones.
4. **Always write the final canonicalization** in each reference to XML. Never rely on the implicit C14N 1.0.
5. **Create three transforms besides canonicalization**: base64, enveloped-signature, and Filter 2.0 with the fixed expression that leaves out every `ds:Signature`. Build all of them on subtrees, with no XPath engine.
6. **Read every other transform as data**: its URI and its XML, with no execution and no loss. Adding a signature to such a document has to work.
7. **Defer the XPath engine** to M13, for XPath and Filter 2.0 together, with a fixed limit on evaluation steps. Design the node-set so that a second, finer kind can be added.
8. **Exclude XSLT for good, and the relationship transform until rades handles OOXML.** Name both as exclusions from requirement (g) in the matrix.
9. **Copy the identifiers from the EN**, and test that none is taken from RFC 9231.
10. **Test in three layers**: our own small cases in the repo; libxml2's and the W3C's cases from a pinned checkout, as `just dss-pdfs` does; and a comparison with the JDK in `just oracles` over the XML that rades signs.

### Alternatives rejected

| Alternative | Why not |
| --- | --- |
| Exclusive C14N only | Requirement (d) says the three "shall be supported", and time stamping or countersigning a foreign signature may need its method |
| Skip C14N 1.1 | Some 200 lines, required by the EN and by XMLDSig 1.1 |
| C14N 1.0 as the default | Copies `xml:id` and gets `xml:base` wrong on subtrees (EN 319 132-1 §4.5, note 1) |
| Exclusive as the default for content | Silently leaves unsigned the prefixes used only inside values |
| Offer "with comments" for signing | "Should not" in (e) and (f), and no effect with `URI=""` or `#id` |
| Enveloped-signature alone | A second enveloped signature breaks the first |
| The XPath form of the fixed filter | Same result; XMLDSig recommends Filter 2.0 before it. It can be added at almost no cost if a consumer lacks Filter 2.0 |
| An XPath engine now | Triples the code of this part, and nothing at B-B or B-T runs it |
| Recognize XPath expressions by their text in foreign signatures | Works only for the forms we know, and would look like XPath support |
| XSLT 1.0 | The largest piece of all, no guaranteed output, and the W3C advises against it |
| A third-party XPath or XSLT crate | ADR-0001 |
| Commit merlin's vectors | No licence, and third-party certificates |

## For the maintainer

- **The exclusions depart from a "shall".** The map says the standard wins, and (g) says that XPath, Filter 2.0, XSLT and the relationship transform "shall be supported". Baseline signatures without them are valid, but rades could not claim full support of (g). It needs an explicit yes in #242 or #245.
- **DTD.** If #241 refuses documents with a DTD, our C14N is partial against its own Recommendation. That has to be named as well.
- **Default for the content.** C14N 1.1 is the correct choice, but the W3C's 2012 interoperability report says Microsoft did not verify it. Whether some validator that matters to rFirma still lacks it is UNVERIFIED. For a whole document, C14N 1.0 writes the same bytes and every implementation has it.
- **Filter 2.0 in the receivers.** XMLDSig only recommends it, so a minimal validator may reject it. #237 and #238 should show which form is common.

## Sources

- [EN]: EN 319 132-1 V1.3.1, §4.5 and §6.3, requirements (d) to (g) and note 6.
- [OPC]: ECMA-376 Part 2, 5th edition (December 2021), §10.5.8 and §10.6. The 4th edition (2012), §13.2.4.24, for the comparison.
- [C14N10], [C14N11], [EXC] and [FILTER2], each with its errata page: [C14N 1.0][E-10], [C14N 1.1][E-11], [exclusive][E-EXC] and [Filter 2.0][E-F2] (none).
- [XMLDSig11], [XPath10] §4, [XSLT10] §16, [RFC3741], [RFC6931] and [RFC9231].
- [BP]: W3C, XML Signature Best Practices. [IOP]: XML Signature 1.1 Interop Test Report, §3.3.
- Size counts: libxml2 `7560679d`, xmlsec `d4475229`, libxslt's main branch on 2026-12-16, and the crates at the versions given.

[EN]: https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf
[OPC]: https://ecma-international.org/publications-and-standards/standards/ecma-376/
[C14N10]: https://www.w3.org/TR/2001/REC-xml-c14n-20010315
[C14N11]: https://www.w3.org/TR/2008/REC-xml-c14n11-20080502/
[EXC]: https://www.w3.org/TR/2002/REC-xml-exc-c14n-20020718/
[FILTER2]: https://www.w3.org/TR/2002/REC-xmldsig-filter2-20021108/
[XMLDSig11]: https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/
[XPath10]: https://www.w3.org/TR/1999/REC-xpath-19991116/
[XSLT10]: https://www.w3.org/TR/1999/REC-xslt-19991116
[RFC3741]: https://www.rfc-editor.org/rfc/rfc3741
[RFC6931]: https://www.rfc-editor.org/rfc/rfc6931
[RFC9231]: https://www.rfc-editor.org/rfc/rfc9231
[BP]: https://www.w3.org/TR/xmldsig-bestpractices/
[IOP]: https://www.w3.org/TR/2012/NOTE-xmldsig-core1-interop-20121113/
[E-10]: https://www.w3.org/2001/03/C14N-errata
[E-11]: https://www.w3.org/2008/05/xml-c14n11-errata
[E-EXC]: https://www.w3.org/2002/07/xml-exc-c14n-errata
[E-F2]: https://www.w3.org/2002/11/xpath-filter2-errata
[W3C-TS]: https://www.w3.org/copyright/test-suites-licenses/
[V-W3C]: https://www.w3.org/TR/2008/NOTE-xmldsig2ed-tests-20080610/c14n11/
[V-LX]: https://gitlab.gnome.org/GNOME/libxml2/-/tree/7560679d44c2bfc98d28b51e8434aeb668e17992/test/c14n
[V-M1]: http://lists.w3.org/Archives/Public/w3c-ietf-xmldsig/2002JanMar/att-0032/01-merlin-exc-c14n-one.tgz
[V-M2]: http://lists.w3.org/Archives/Public/w3c-ietf-xmldsig/2002AprJun/att-0056/01-merlin-iaikTests-two.tar.gz
[V-M3]: http://lists.w3.org/Archives/Public/w3c-ietf-xmldsig/2002AprJun/att-0228/01-merlin-c14n-three.tar.gz
[V-M4]: http://lists.w3.org/Archives/Public/w3c-ietf-xmldsig/2002AprJun/att-0306/02-merlin-xpath-filter2-three.tar.gz
[V-M5]: http://lists.w3.org/Archives/Public/w3c-ietf-xmldsig/2002AprJun/att-0016/01-merlin-xmldsig-twenty-three.tar.gz
[V-PH]: http://lists.w3.org/Archives/Public/w3c-ietf-xmldsig/2003JulSep/att-0018/phaos-xmldsig-three.zip
[V-XS]: https://github.com/lsh123/xmlsec/tree/d44752299fc1bd1e04a70889c1b44ab90d2ba3da/tests
[V-SA]: https://github.com/apache/santuario-xml-security-java/tree/e4cf3d1742e9aa0ecde889eb5d59e7a9a4d58a73/src/test/resources
[V-XA]: https://github.com/apache/xalan-test
[V-XML]: https://www.w3.org/XML/Test/
