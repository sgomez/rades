# XAdES B-B and B-T requirements matrix

The creation side of XAdES B-B and B-T, from EN 319 132-1 V1.3.1 §6.3 Table 2 and its requirements (a) to (n), as ADR-0001 asks. Each row names the test that covers it, the ticket of spec #255 that will, or the reason it is excluded. Tests are `file::test` under `tests/`; DSS validates every golden vector of `tests/xades` and signs the same cases to compare them (`oracles/README.md`).

Obligation is that of a generator at the level of the row.

## EN 319 132-1 §6.3

| Item | Obligation | Covered by |
| --- | --- | --- |
| `ds:KeyInfo/ds:X509Data` with the signing certificate, (a) to (c) | shall | `xades_enveloping::key_info_carries_the_signer_certificate` |
| `ds:SignedInfo/ds:CanonicalizationMethod`, (d) and (e): "with comments" should not be used | shall | `xades_enveloping::the_data_to_sign_is_the_canonical_signed_info_in_each_canonicalization`, `dss_xades_bb::each_signature_canonicalization_matches_its_golden_vector`; the three with comments are refused (`xades_enveloping::a_canonicalization_with_comments_is_refused_before_any_data_to_sign`) |
| `ds:Reference`, at least two, the `SignedProperties` one with its `Type` | shall | `xades_enveloping::the_signed_properties_reference_names_its_type_and_its_canonicalization_last`, `xades_enveloping::the_signed_properties_reference_digests_their_exclusive_canonical_form` |
| `ds:Transforms`, (g): base64 | may | `xades_enveloping::the_content_is_enveloped_in_base64_and_its_reference_digests_it`, `xades_enveloping::any_bytes_are_enveloped` |
| `ds:Transforms`, (g): `enveloped-signature` and the fixed XPath Filter 2.0 filter | may | #262 |
| `ds:Transforms`, (g): general XPath and general XPath Filter 2.0 | should be supported | Excluded until M13: no XPath engine and no caller-supplied XPath (#255). What rades creates still conforms: (g) is a *should* on a signature's content |
| `ds:Transforms`, (g): XSLT | should be supported | Excluded for good: rades never runs a style sheet (#255) |
| `ds:Transforms`, (g): OOXML relationship transform | should be supported | Excluded until rades handles OOXML (#255) |
| Every reference that ends in a node-set names its canonicalization last | (spec #255) | `xades_enveloping::the_signed_properties_reference_names_its_type_and_its_canonicalization_last` |
| `SigningTime` in UTC, (h) | shall | `xades_enveloping::signed_properties_carry_the_signing_time_the_certificate_digest_and_the_mime_type` |
| `SigningCertificateV2`, without `URI` (i) or `IssuerSerialV2` (j) | shall | `xades_enveloping::signed_properties_carry_the_signing_time_the_certificate_digest_and_the_mime_type`; DSS writes `IssuerSerialV2`, an accepted difference of the comparison |
| `SigningCertificate`, `SignerRole` and `SignatureProductionPlace` v1 | shall not | No option writes them; only the AGE 1.9 recipe will, outside baseline (#276) |
| `DataObjectFormat` with `MimeType` for every signed data object, (k) | conditional | `xades_enveloping::signed_properties_carry_the_signing_time_the_certificate_digest_and_the_mime_type`, `xades_enveloping::an_empty_mime_type_is_refused`, `xades_enveloping::the_mime_type_is_escaped` |
| `SignerRoleV2`, `SignatureProductionPlaceV2` | may | #267 |
| `CommitmentTypeIndication`, the URI only | may | `xades_commitment::each_named_type_is_written_by_its_uri_alone_after_the_data_object_formats`, `xades_commitment::another_type_by_uri_is_written_and_escaped`, `dss_xades_bb::commitment_types_match_their_golden_vectors`, `dss_xades_bb::a_tampered_commitment_matches_its_golden_vector`; `Description` is an accepted difference of the DSS comparison |
| `CommitmentTypeIndication` with an OID alone or with qualifiers | may | Excluded: XAdES names a commitment type by URI, and its qualifiers are free XML that no consumer uses (#243); refused before any data to sign (`xades_commitment::a_type_with_an_oid_alone_is_refused_before_any_data_to_sign`, `xades_commitment::a_qualifier_is_refused_before_any_data_to_sign`) |
| `CounterSignature` and detached countersignatures | may | #273 |
| `AllDataObjectsTimeStamp` | may | #270 |
| `SignaturePolicyIdentifier`, explicit | may | #266 |
| `SignaturePolicyIdentifier`, implied | may | Excluded: read, never created (#255) |
| `SignaturePolicyStore`, (m) | conditional | #266 |
| `SignatureTimeStamp`, one token each, (n) | shall at B-T | #274 |

## Algorithms

| Item | Covered by |
| --- | --- |
| RSA PKCS#1 v1.5, RSA-PSS (URI without parameters) and ECDSA with SHA-256, SHA-384 and SHA-512 | `xades_enveloping::each_algorithm_writes_its_uris`, `dss_xades_bb::each_algorithm_matches_its_golden_vector` |
| RSA-PSS and ECDSA with SHA-3 | `dss_xades_bb::each_algorithm_matches_its_golden_vector` |
| ECDSA as `r ‖ s` at the width of the curve order | `xades_enveloping::an_ecdsa_value_is_written_as_r_and_s_at_the_width_of_the_curve_order`, `xades_enveloping::signature_values_of_the_wrong_shape_are_refused` |
| RSA PKCS#1 v1.5 with SHA-3 | Excluded: XML Signature has no URI for it; refused before any data to sign (`xades_enveloping::rsa_pkcs1_with_sha3_is_refused_before_any_data_to_sign`) |
| SHA-1 to sign or digest | Excluded: `DigestAlgorithm` has no SHA-1 |

## Packagings and inputs

| Item | Covered by |
| --- | --- |
| Enveloping any bytes | `xades_enveloping::any_bytes_are_enveloped`, `dss_xades_bb::binary_content_matches_its_golden_vector` |
| The same inputs give the same bytes | `xades_enveloping::the_same_inputs_give_the_same_bytes_and_other_content_other_ids` |
| A tampered copy fails | `dss_xades_bb::tampered_copies_match_their_golden_vectors`: DSS fails a copy with the content changed and one with `SigningTime` changed; for a detached signature, one with a reference digest changed, one with `SigningTime` changed and the signature given the wrong content (`dss_xades_bb::tampered_detached_copies_match_their_golden_vectors`) |
| Enveloped | #262 |
| Detached over bytes | `xades_detached::a_detached_reference_names_its_uri_and_digests_the_bytes_as_they_are`, `dss_xades_bb::detached_over_bytes_matches_its_golden_vector` |
| Detached over a digest alone | `xades_detached::a_digest_alone_stands_for_the_content`, `xades_detached::a_digest_of_the_wrong_length_is_refused_before_any_data_to_sign`, `dss_xades_bb::detached_over_a_digest_matches_its_golden_vector` |
| Several references, detached and enveloping, each with its `DataObjectFormat` | `xades_detached::several_detached_references_each_have_their_data_object_format`, `xades_detached::several_objects_are_enveloped_each_with_its_reference_and_format`, `dss_xades_bb::several_detached_references_match_their_golden_vector`, `dss_xades_bb::several_enveloped_objects_match_their_golden_vector` |
| A missing MIME type cannot be expressed | Every constructor takes one; a blank one is refused (`xades_detached::a_blank_mime_type_is_refused`) |
| A detached reference to nothing outside, or none at all | Refused (`xades_detached::a_detached_uri_that_names_nothing_outside_is_refused`, `xades_detached::no_reference_is_refused`) |
| Internally detached and the insertion point | #279 |
| Naming an element with no identifier | Excluded: no XPath (#255) |
| `ds:Manifest` one level deep, with a `DataObjectFormat` for it and one for each reference inside | `xades_manifest::the_manifest_lists_each_reference_inside_an_object`, `xades_manifest::the_signature_references_the_manifest_and_canonicalizes_it`, `xades_manifest::the_manifest_reference_digests_the_canonical_manifest`, `xades_manifest::the_manifest_and_each_reference_inside_have_a_data_object_format`, `dss_xades_bb::a_manifest_matches_its_golden_vector`, `dss_xades_bb::tampered_manifest_copies_match_their_golden_vectors`; DSS writes no `DataObjectFormat` for the references inside, an accepted difference of the comparison |
| A `ds:Manifest` deeper than one level | Excluded: a manifest lists `Detached` references only, so no type holds a second one (`xades::sign_manifest`) |
| Fetching external URIs or style sheets | Excluded for good (#255) |
| DOCTYPE, XML 1.1, encodings other than UTF-8, UTF-16, US-ASCII and ISO-8859-1 | Excluded: refused on opening (#255) |
| XAdES 1.1.1 and 1.2.2, plain XMLDSig | Excluded: read, never created (#255) |

## TS 119 134-2

| Cases | Covered by |
| --- | --- |
| `XAdES/BB/1..17` but `/6`, `/8`, `/9` | The rows above, as the tickets of #255 land |
| `XAdES/BB/6`, `/8`, `/9` | Excluded: attribute certificates and signed assertions, read raw (#255) |
| `XAdES/BT/1..4` | #274 |
| `XAdES/AUG/*` | Excluded: they end at B-LTA (M14, M15) |
| Negative cases | About validating a foreign signature: M13 (`docs/roadmap.md`) |
