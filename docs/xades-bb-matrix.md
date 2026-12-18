# XAdES B-B and B-T requirements matrix

The creation side of XAdES B-B and B-T, from EN 319 132-1 V1.3.1 §6.3 Table 2 and its requirements (a) to (n), as ADR-0001 asks. Each row names the test that covers it, the issue that will, or the reason it is excluded. Tests are `file::test` under `tests/`; DSS validates every golden vector of `tests/xades` and signs the same cases to compare them (`oracles/README.md`).

Obligation is that of a generator at the level of the row.

Every *shall* row is covered. Cases of TS 119 134-2 that rades does not yet create are open issues, named in the last table; until they close, the README does not mark XAdES B-B and B-T as complete (⭐).

## EN 319 132-1 §6.3

| Item | Obligation | Covered by |
| --- | --- | --- |
| `ds:KeyInfo/ds:X509Data` with the signing certificate, (a) to (c) | shall | `xades_enveloping::key_info_carries_the_signer_certificate` |
| `ds:SignedInfo/ds:CanonicalizationMethod`, (d) and (e): "with comments" should not be used | shall | `xades_enveloping::the_data_to_sign_is_the_canonical_signed_info_in_each_canonicalization`, `dss_xades_bb::each_signature_canonicalization_matches_its_golden_vector`; the three with comments are refused (`xades_enveloping::a_canonicalization_with_comments_is_refused_before_any_data_to_sign`) |
| `ds:Reference`, at least two, the `SignedProperties` one with its `Type` | shall | `xades_enveloping::the_signed_properties_reference_names_its_type_and_its_canonicalization_last`, `xades_enveloping::the_signed_properties_reference_digests_their_exclusive_canonical_form` |
| `ds:Transforms`, (g): base64 | may | `xades_enveloping::the_content_is_enveloped_in_base64_and_its_reference_digests_it`, `xades_enveloping::any_bytes_are_enveloped` |
| `ds:Transforms`, (g): `enveloped-signature` and the fixed XPath Filter 2.0 filter | may | `xades_enveloped::the_alone_form_goes_last_in_the_root_and_digests_the_document_without_it`, `xades_enveloped::the_open_form_leaves_out_every_signature_with_the_fixed_filter`, `dss_xades_bb::each_enveloped_case_and_its_tampered_copy_match_their_golden_vectors` |
| `ds:Transforms`, (g): general XPath and general XPath Filter 2.0 | should be supported | Excluded until M13: no XPath engine and no caller-supplied XPath (#255). What rades creates still conforms: (g) is a *should* on a signature's content |
| `ds:Transforms`, (g): XSLT | should be supported | Excluded for good: rades never runs a style sheet (#255) |
| `ds:Transforms`, (g): OOXML relationship transform | should be supported | Excluded until rades handles OOXML (#255) |
| Every reference that ends in a node-set names its canonicalization last | (spec #255) | `xades_enveloping::the_signed_properties_reference_names_its_type_and_its_canonicalization_last`, `xades_enveloped::the_content_canonicalization_is_one_of_the_three_without_comments` |
| `ds:KeyInfo` signed, with its own `DataObjectFormat`, `SignedProperties` last | may | `xades_key_info::the_key_info_is_not_signed_by_default`, `xades_key_info::a_signed_key_info_has_an_id_its_own_reference_and_its_own_data_object_format`, `xades_key_info::the_signed_properties_reference_stays_last`, `xades_key_info::the_key_info_reference_digests_its_canonical_form_in_the_chosen_canonicalization`, `dss_xades_bb::a_signed_key_info_matches_its_golden_vectors`, `dss_xades_bb::a_tampered_key_info_matches_its_golden_vector`; DSS puts the `KeyInfo` reference last, an accepted difference (#239) |
| `SigningTime` in UTC, (h) | shall | `xades_enveloping::signed_properties_carry_the_signing_time_the_certificate_digest_and_the_mime_type` |
| `SigningCertificateV2`, without `URI` (i) or `IssuerSerialV2` (j) | shall | `xades_enveloping::signed_properties_carry_the_signing_time_the_certificate_digest_and_the_mime_type`; DSS writes `IssuerSerialV2`, an accepted difference of the comparison |
| `SigningCertificate`, `SignerRole` and `SignatureProductionPlace` v1 | shall not | No baseline option writes them; only the AGE 1.9 recipe does, outside baseline ([below](#the-age-19-recipe), ADR-0005) |
| `DataObjectFormat` with `MimeType` for every signed data object, (k) | conditional | `xades_enveloping::signed_properties_carry_the_signing_time_the_certificate_digest_and_the_mime_type`, `xades_enveloping::an_empty_mime_type_is_refused`, `xades_enveloping::the_mime_type_is_escaped` |
| `SignerRoleV2`, `SignatureProductionPlaceV2` | may | `xades_place_roles::the_production_place_is_written_in_v2_form_before_the_roles`, `dss_xades_bb::a_production_place_and_claimed_roles_match_their_golden_vector` |
| `SignerRoleV2` with certified roles or signed assertions | may | Excluded: attribute certificates and signed assertions cannot be expressed, only read raw; `xades_place_roles::certified_attributes_and_signed_assertions_cannot_be_expressed` (#255) |
| `CommitmentTypeIndication`, the URI only | may | `xades_commitment::each_named_type_is_written_by_its_uri_alone_after_the_data_object_formats`, `xades_commitment::another_type_by_uri_is_written_and_escaped`, `dss_xades_bb::commitment_types_match_their_golden_vectors`, `dss_xades_bb::a_tampered_commitment_matches_its_golden_vector`; `Description` is an accepted difference of the DSS comparison; read with its scope, unmatched `ObjectReference`s reported (`xades_commitment::a_commitment_for_objects_reads_their_references_in_document_order`, `xades_commitment::an_object_reference_matching_no_reference_is_kept_and_reported`) |
| `CommitmentTypeIndication` with an OID alone or with qualifiers | may | Excluded: XAdES names a commitment type by URI, and its qualifiers are free XML that no consumer uses (#243); refused before any data to sign (`xades_commitment::a_type_with_an_oid_alone_is_refused_before_any_data_to_sign`, `xades_commitment::a_qualifier_is_refused_before_any_data_to_sign`) |
| `CounterSignature` and detached countersignatures, over the whole canonicalized `ds:SignatureValue` element, with the countersigned signature `Type` | may | `xades_countersign`, `dss_xades_countersign` ([several signers](xades-signers-matrix.md)) |
| No `DataObjectFormat` in a countersignature that signs only the countersigned signature, (k) | shall not | `xades_countersign::a_countersignature_has_no_signed_data_object_properties`; DSS labels a detached countersignature `XAdES-BES`, not seeing it as one (`tests/xades/manifest-countersign.tsv`); the ETSI checker judges a detached one as a standalone signature and fails `SignedProperties-{CheckSchemaForChildren}` for the missing `SignedDataObjectProperties`, which (k) forbids here: a limit of the tool, not of the signature |
| `AllDataObjectsTimeStamp` | may | `xades_content_time_stamp::the_pending_signature_exposes_the_output_of_each_reference_concatenated`, `xades_content_time_stamp::the_token_is_written_with_its_canonicalization_after_the_data_object_formats`, `xades_content_time_stamp::the_data_to_sign_changes_once_the_time_stamp_is_added`, `xades_content_time_stamp::a_token_over_other_data_is_refused`, `xades_content_time_stamp::a_signed_key_info_is_stamped_after_the_content`, `dss_xades_bb::content_time_stamps_match_their_golden_vectors`, `dss_xades_bb::a_tampered_content_time_stamp_matches_its_golden_vector`; a signature over a digest alone has nothing to stamp (`xades_content_time_stamp::a_detached_digest_alone_has_nothing_to_stamp`) |
| `SignaturePolicyIdentifier`, explicit | may | `xades_policy::a_policy_by_oid_is_written_as_a_urn_with_its_sha1_hash_and_spuri`, `xades_policy::a_policy_by_uri_is_written_as_the_uri_alone`, `xades_policy::a_policy_with_both_names_the_oid_and_gives_the_uri_as_spuri`, `xades_policy::user_notices_and_document_specifications_are_written`, `xades_policy::a_hash_of_the_wrong_length_is_refused`; `dss_xades_bb::signature_policies_match_their_golden_vectors` under the AGE 1.9 policy and under a URI alone |
| `SignaturePolicyIdentifier`, implied | may | Excluded: read, never created (#255) |
| `SignaturePolicyStore`, (m) | conditional | Not covered: the options name a policy by identifier, hash and qualifiers, and no store is written (#309) |
| `SignatureTimeStamp`, one token each, (n) | shall at B-T | `xades_bt::the_time_stamp_goes_in_new_unsigned_properties_after_the_signed_ones`, `xades_bt::the_request_covers_the_canonical_signature_value_element`, `xades_bt::the_time_stamp_names_the_chosen_canonicalization`, `xades_bt::a_second_time_stamp_goes_after_the_first`, `xades_bt::existing_unsigned_properties_get_signature_properties_first`, `dss_xades_bt::each_packaging_matches_its_golden_vector`; DSS adds the same tokens to the same B-B signatures and every field matches |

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
| A tampered copy fails | `dss_xades_bb::tampered_copies_match_their_golden_vectors`: DSS fails a copy with the content changed and one with `SigningTime` changed; for a detached signature, one with a reference digest changed, one with `SigningTime` changed and the signature given the wrong content (`dss_xades_bb::tampered_detached_copies_match_their_golden_vectors`); for enveloped, `dss_xades_bb::each_enveloped_case_and_its_tampered_copy_match_their_golden_vectors` and `dss_xades_bb::an_enveloped_copy_with_tampered_properties_matches_its_golden_vector` |
| Enveloped, alone or open, with no default for either | `xades_enveloped::the_alone_form_goes_last_in_the_root_and_digests_the_document_without_it`, `xades_enveloped::the_open_form_leaves_out_every_signature_with_the_fixed_filter`, `dss_xades_bb::each_enveloped_case_and_its_tampered_copy_match_their_golden_vectors` |
| Content canonicalization, one of the three without comments, C14N 1.1 by default | `xades_enveloped::the_content_canonicalization_is_one_of_the_three_without_comments`, `xades_enveloped::the_content_is_canonicalized_after_leaving_the_signature_out` |
| An ancestor of what is signed with `xml:base`, `xml:lang` or `xml:space`, which an inclusive canonicalization inherits | Refused by name (`xades_enveloped::an_inherited_xml_attribute_is_refused_by_name_unless_the_canonicalization_is_exclusive`); exclusive still signs it (`dss_xades_bb`, `enveloped-xml-lang`) |
| Insert only: the rest of the bytes kept, an empty root `<r/>` becomes `<r></r>` | `xades_enveloped::the_alone_form_goes_last_in_the_root_and_digests_the_document_without_it`, `xades_enveloped::an_empty_root_gets_a_start_and_an_end_tag` |
| What rades inserts in the document's encoding, character references where it cannot hold a character | `xades_enveloped::what_rades_inserts_is_in_the_documents_encoding` (UTF-16), `xades_enveloped::what_an_eight_bit_encoding_cannot_hold_is_written_as_a_character_reference` (ISO-8859-1, US-ASCII) |
| Signature wrapping: a document that already holds a `ds:Signature` | Refused by `sign_enveloped` (`xades_enveloped::a_document_that_already_holds_a_signature_is_refused`); `co_sign_enveloped` checks every earlier reference instead (below) |
| Detached over bytes | `xades_detached::a_detached_reference_names_its_uri_and_digests_the_bytes_as_they_are`, `dss_xades_bb::detached_over_bytes_matches_its_golden_vector` |
| Detached over a digest alone | `xades_detached::a_digest_alone_stands_for_the_content`, `xades_detached::a_digest_of_the_wrong_length_is_refused_before_any_data_to_sign`, `dss_xades_bb::detached_over_a_digest_matches_its_golden_vector` |
| Several references, detached and enveloping, each with its `DataObjectFormat` | `xades_detached::several_detached_references_each_have_their_data_object_format`, `xades_detached::several_objects_are_enveloped_each_with_its_reference_and_format`, `dss_xades_bb::several_detached_references_match_their_golden_vector`, `dss_xades_bb::several_enveloped_objects_match_their_golden_vector` |
| A missing MIME type cannot be expressed | Every constructor takes one; a blank one is refused (`xades_detached::a_blank_mime_type_is_refused`) |
| A detached reference to nothing outside, or none at all | Refused (`xades_detached::a_detached_uri_that_names_nothing_outside_is_refused`, `xades_detached::no_reference_is_refused`) |
| Internally detached, the insertion point and the co-signature of an internally detached signature | The rows of [`xades-internally-detached-matrix.md`](xades-internally-detached-matrix.md) |
| Naming an element with no identifier | Excluded: no XPath (#255) |
| `ds:Manifest` one level deep, with a `DataObjectFormat` for its reference only | `xades_manifest::the_manifest_lists_each_reference_inside_an_object`, `xades_manifest::the_signature_references_the_manifest_and_canonicalizes_it`, `xades_manifest::the_manifest_reference_digests_the_canonical_manifest`, `xades_manifest::only_the_manifest_reference_has_a_data_object_format`, `dss_xades_bb::a_manifest_matches_its_golden_vector`, `dss_xades_bb::tampered_manifest_copies_match_their_golden_vectors`; EN 319 132-1 ties `ObjectReference` to the references of the signature, and the ETSI conformance checker rejects one for a reference inside the manifest; DSS writes none either |
| A `ds:Manifest` deeper than one level | Excluded: a manifest lists `Detached` references only, so no type holds a second one (`xades::sign_manifest`) |
| Fetching external URIs or style sheets | Excluded for good (#255) |
| DOCTYPE, XML 1.1, encodings other than UTF-8, UTF-16, US-ASCII and ISO-8859-1 | Excluded: refused on opening (#255) |
| XAdES 1.1.1 and 1.2.2, plain XMLDSig | Excluded: read, never created (#255) |

## The AGE 1.9 recipe

Not baseline: the one exception to EN 319 132-1, for `@firma`'s validators (ADR-0005). DSS validates its vectors (`tests/xades/manifest-age.tsv`); their level is what DSS reports, not a claim.

| Item | Covered by |
| --- | --- |
| `SigningCertificate` v1 with `CertDigest` and `IssuerSerial`, RFC 4514 issuer and decimal serial | `xades_age::the_signing_certificate_is_v1_with_an_rfc_4514_issuer_and_a_decimal_serial` |
| `ExplicitPolicy::age_v1_9` always, no other policy and no V2 property expressible | `xades_age::the_policy_is_always_age_1_9`; `AgeOptions` has no setter for either |
| A `DataObjectFormat` always | `xades_age::the_document_has_its_data_object_format`, `xades_age::a_baseline_signature_is_countersigned_under_the_recipe` |
| `SignerRole` and `SignatureProductionPlace` v1 when given; a postal address refused, v1 has no street | `xades_age::place_and_roles_are_written_in_v1_form_when_given`, `xades_age::a_postal_address_is_refused_since_v1_has_no_street` |
| Enveloped, alone or open, and internally detached | `xades_age::the_enveloped_forms_are_those_of_baseline`, `xades_age::an_element_is_signed_internally_detached`, `dss_xades_age::an_enveloped_signature_with_role_place_and_commitment_matches_its_golden_vectors`, `dss_xades_age::an_internally_detached_signature_matches_its_golden_vectors` |
| Enveloping and externally detached refused, never switched | `xades_age::enveloping_and_externally_detached_are_refused_never_switched` |
| Canonicalizations, signed `KeyInfo`, commitments and content time stamps as in baseline | `xades_age::canonicalizations_key_info_and_commitments_are_those_of_baseline`, `xades_age::a_content_time_stamp_is_added_as_in_baseline` |
| Co-signed, countersigned and time-stamped through the same operations, each way | `xades_age::a_recipe_signature_is_co_signed_by_baseline_and_under_the_recipe`, `xades_age::a_baseline_signature_is_countersigned_under_the_recipe`, `xades_age::a_recipe_signature_is_countersigned_by_baseline`, `xades_age::a_recipe_signature_is_time_stamped_as_in_baseline`, `dss_xades_age` |
| Baseline keeps signing under AGE 1.9 with V2 properties | `xades_age::baseline_keeps_signing_under_age_1_9_with_v2_properties` |

## Several signers

Co-signatures, countersignatures and time stamps on signatures already in a document: [their own matrix](xades-signers-matrix.md).

## TS 119 134-2

| Case | Covered by |
| --- | --- |
| `XAdES/BB/1` | `xades_enveloping::signed_properties_carry_the_signing_time_the_certificate_digest_and_the_mime_type`, `dss_xades_bb::each_algorithm_matches_its_golden_vector` |
| `XAdES/BB/2` | `xades_detached::several_detached_references_each_have_their_data_object_format`, `xades_detached::several_objects_are_enveloped_each_with_its_reference_and_format`, `dss_xades_bb::several_detached_references_match_their_golden_vector` |
| `XAdES/BB/3` | `xades_commitment::each_named_type_is_written_by_its_uri_alone_after_the_data_object_formats`, `dss_xades_bb::commitment_types_match_their_golden_vectors` |
| `XAdES/BB/4` | Not covered: a commitment for one signed data object, only `AllSignedDataObjects` is written (#307) |
| `XAdES/BB/5` | `xades_place_roles::the_production_place_is_written_in_v2_form_before_the_roles`, `dss_xades_bb::a_production_place_and_claimed_roles_match_their_golden_vector` |
| `XAdES/BB/6`, `/8`, `/9` | Excluded: attribute certificates and signed assertions, read raw (#255) |
| `XAdES/BB/7` | `xades_place_roles::the_production_place_is_written_in_v2_form_before_the_roles`, `dss_xades_bb::a_production_place_and_claimed_roles_match_their_golden_vector` |
| `XAdES/BB/10` | `xades_countersign`, `dss_xades_countersign` ([several signers](xades-signers-matrix.md)) |
| `XAdES/BB/11` | `xades_content_time_stamp::the_token_is_written_with_its_canonicalization_after_the_data_object_formats`, `dss_xades_bb::content_time_stamps_match_their_golden_vectors` |
| `XAdES/BB/12` | Not covered: only `AllDataObjectsTimeStamp` is written (#308) |
| `XAdES/BB/13` | Not covered: it needs a commitment for one object (#307) and an `IndividualDataObjectsTimeStamp` (#308), and a signed assertion and a certified role, excluded above; the claimed role, place and countersignature it also lists are covered by `/5`, `/7` and `/10` |
| `XAdES/BB/14`, `/15` | `xades_policy::a_policy_by_oid_is_written_as_a_urn_with_its_sha1_hash_and_spuri`, `xades_policy::user_notices_and_document_specifications_are_written`, `dss_xades_bb::signature_policies_match_their_golden_vectors` |
| `XAdES/BB/16`, `/17` | Not covered: no `SignaturePolicyStore` (#309) |
| `XAdES/BT/1` | `xades_bt::the_time_stamp_goes_in_new_unsigned_properties_after_the_signed_ones`, `dss_xades_bt::each_packaging_matches_its_golden_vector`: DSS validates each at `XAdES-BASELINE-T` and fails `bt-enveloping-tampered.xml`; with the token of another signature, `bt-enveloping-tampered-stamp.xml` drops to B-B |
| `XAdES/BT/2` | Not covered: it needs an `IndividualDataObjectsTimeStamp` (#308) |
| `XAdES/BT/3` | `xades_bt::a_second_time_stamp_goes_after_the_first`, `dss_xades_bt::a_second_time_stamp_matches_its_golden_vector` |
| `XAdES/BT/4` | Not covered: it needs a commitment for one object (#307) and an `IndividualDataObjectsTimeStamp` (#308), and a certified role, excluded above; with a claimed role: `dss_xades_bt::a_signature_with_a_claimed_role_matches_its_golden_vector` |
| `XAdES/AUG/*` | Excluded: they end at B-LTA (M14, M15) |
| Negative cases | About validating a foreign signature: M13 (`docs/roadmap.md`) |
