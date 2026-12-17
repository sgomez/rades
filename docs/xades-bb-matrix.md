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
| `ds:Transforms`, (g): `enveloped-signature` and the fixed XPath Filter 2.0 filter | may | `xades_enveloped::the_alone_form_goes_last_in_the_root_and_digests_the_document_without_it`, `xades_enveloped::the_open_form_leaves_out_every_signature_with_the_fixed_filter`, `dss_xades_bb::each_enveloped_case_and_its_tampered_copy_match_their_golden_vectors` |
| `ds:Transforms`, (g): general XPath and general XPath Filter 2.0 | should be supported | Excluded until M13: no XPath engine and no caller-supplied XPath (#255). What rades creates still conforms: (g) is a *should* on a signature's content |
| `ds:Transforms`, (g): XSLT | should be supported | Excluded for good: rades never runs a style sheet (#255) |
| `ds:Transforms`, (g): OOXML relationship transform | should be supported | Excluded until rades handles OOXML (#255) |
| Every reference that ends in a node-set names its canonicalization last | (spec #255) | `xades_enveloping::the_signed_properties_reference_names_its_type_and_its_canonicalization_last`, `xades_enveloped::the_content_canonicalization_is_one_of_the_three_without_comments` |
| `ds:KeyInfo` signed, with its own `DataObjectFormat`, `SignedProperties` last | may | `xades_key_info::the_key_info_is_not_signed_by_default`, `xades_key_info::a_signed_key_info_has_an_id_its_own_reference_and_its_own_data_object_format`, `xades_key_info::the_signed_properties_reference_stays_last`, `xades_key_info::the_key_info_reference_digests_its_canonical_form_in_the_chosen_canonicalization`, `dss_xades_bb::a_signed_key_info_matches_its_golden_vectors`, `dss_xades_bb::a_tampered_key_info_matches_its_golden_vector`; DSS puts the `KeyInfo` reference last, an accepted difference (#239) |
| `SigningTime` in UTC, (h) | shall | `xades_enveloping::signed_properties_carry_the_signing_time_the_certificate_digest_and_the_mime_type` |
| `SigningCertificateV2`, without `URI` (i) or `IssuerSerialV2` (j) | shall | `xades_enveloping::signed_properties_carry_the_signing_time_the_certificate_digest_and_the_mime_type`; DSS writes `IssuerSerialV2`, an accepted difference of the comparison |
| `SigningCertificate`, `SignerRole` and `SignatureProductionPlace` v1 | shall not | No option writes them; only the AGE 1.9 recipe will, outside baseline (#276) |
| `DataObjectFormat` with `MimeType` for every signed data object, (k) | conditional | `xades_enveloping::signed_properties_carry_the_signing_time_the_certificate_digest_and_the_mime_type`, `xades_enveloping::an_empty_mime_type_is_refused`, `xades_enveloping::the_mime_type_is_escaped` |
| `SignerRoleV2`, `SignatureProductionPlaceV2` | may | `xades_place_roles::the_production_place_is_written_in_v2_form_before_the_roles`, `dss_xades_bb::a_production_place_and_claimed_roles_match_their_golden_vector` |
| `SignerRoleV2` with certified roles or signed assertions | may | Excluded: attribute certificates and signed assertions cannot be expressed, only read raw; `xades_place_roles::certified_attributes_and_signed_assertions_cannot_be_expressed` (#255) |
| `CommitmentTypeIndication`, the URI only | may | `xades_commitment::each_named_type_is_written_by_its_uri_alone_after_the_data_object_formats`, `xades_commitment::another_type_by_uri_is_written_and_escaped`, `dss_xades_bb::commitment_types_match_their_golden_vectors`, `dss_xades_bb::a_tampered_commitment_matches_its_golden_vector`; `Description` is an accepted difference of the DSS comparison |
| `CommitmentTypeIndication` with an OID alone or with qualifiers | may | Excluded: XAdES names a commitment type by URI, and its qualifiers are free XML that no consumer uses (#243); refused before any data to sign (`xades_commitment::a_type_with_an_oid_alone_is_refused_before_any_data_to_sign`, `xades_commitment::a_qualifier_is_refused_before_any_data_to_sign`) |
| `CounterSignature` and detached countersignatures, over the whole canonicalized `ds:SignatureValue` element, with the countersigned signature `Type` | may | `xades_countersign`, `dss_xades_countersign` (*Several signers* below) |
| No `DataObjectFormat` in a countersignature that signs only the countersigned signature, (k) | shall not | `xades_countersign::a_countersignature_has_no_signed_data_object_properties`; DSS labels a detached countersignature `XAdES-BES`, not seeing it as one (`tests/xades/manifest-countersign.tsv`) |
| `AllDataObjectsTimeStamp` | may | `xades_content_time_stamp::the_pending_signature_exposes_the_output_of_each_reference_concatenated`, `xades_content_time_stamp::the_token_is_written_with_its_canonicalization_after_the_data_object_formats`, `xades_content_time_stamp::the_data_to_sign_changes_once_the_time_stamp_is_added`, `xades_content_time_stamp::a_token_over_other_data_is_refused`, `dss_xades_bb::content_time_stamps_match_their_golden_vectors`, `dss_xades_bb::a_tampered_content_time_stamp_matches_its_golden_vector`; a signature over a digest alone has nothing to stamp (`xades_content_time_stamp::a_detached_digest_alone_has_nothing_to_stamp`) |
| `SignaturePolicyIdentifier`, explicit | may | `xades_policy::a_policy_by_oid_is_written_as_a_urn_with_its_sha1_hash_and_spuri`, `xades_policy::a_policy_by_uri_is_written_as_the_uri_alone`, `xades_policy::a_policy_with_both_names_the_oid_and_gives_the_uri_as_spuri`, `xades_policy::user_notices_and_document_specifications_are_written`, `xades_policy::a_hash_of_the_wrong_length_is_refused`; `dss_xades_bb::signature_policies_match_their_golden_vectors` under the AGE 1.9 policy and under a URI alone |
| `SignaturePolicyIdentifier`, implied | may | Excluded: read, never created (#255) |
| `SignaturePolicyStore`, (m) | conditional | Excluded: the options name a policy by identifier, hash and qualifiers; embedding its document is not in spec #255 |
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
| Internally detached and the insertion point | #279 |
| Naming an element with no identifier | Excluded: no XPath (#255) |
| `ds:Manifest` one level deep, with a `DataObjectFormat` for it and one for each reference inside | `xades_manifest::the_manifest_lists_each_reference_inside_an_object`, `xades_manifest::the_signature_references_the_manifest_and_canonicalizes_it`, `xades_manifest::the_manifest_reference_digests_the_canonical_manifest`, `xades_manifest::the_manifest_and_each_reference_inside_have_a_data_object_format`, `dss_xades_bb::a_manifest_matches_its_golden_vector`, `dss_xades_bb::tampered_manifest_copies_match_their_golden_vectors`; DSS writes no `DataObjectFormat` for the references inside, an accepted difference of the comparison |
| A `ds:Manifest` deeper than one level | Excluded: a manifest lists `Detached` references only, so no type holds a second one (`xades::sign_manifest`) |
| Fetching external URIs or style sheets | Excluded for good (#255) |
| DOCTYPE, XML 1.1, encodings other than UTF-8, UTF-16, US-ASCII and ISO-8859-1 | Excluded: refused on opening (#255) |
| XAdES 1.1.1 and 1.2.2, plain XMLDSig | Excluded: read, never created (#255) |

## Several signers

| Item | Covered by |
| --- | --- |
| Co-signing the open enveloped form, with the co-signer's own algorithm, time, canonicalizations and form | `xades_co_sign::a_second_signer_co_signs_the_open_form_with_their_own_options`, `xades_co_sign::the_co_signer_may_close_the_document_with_the_alone_form`, `dss_xades_co_sign::co_signatures_of_the_open_form_match_their_golden_vectors`; DSS validates every signature and co-signs the same to compare |
| A document signed with `enveloped-signature` alone | Refused before any data to sign (`xades_co_sign::a_document_signed_with_enveloped_signature_alone_is_refused`) |
| Every earlier reference covers the same octets before and after the addition | `xades_co_sign::any_change_to_what_an_earlier_reference_covers_is_refused` |
| An earlier reference rades cannot evaluate: unknown transform, ambiguous or external target | Refused (`xades_co_sign::an_earlier_reference_that_cannot_be_evaluated_is_refused`) |
| A signature with an archive time stamp | Refused until M15 (`xades_co_sign::a_signature_with_an_archive_time_stamp_is_refused`) |
| Earlier signatures keep their bytes | `xades_co_sign::a_second_signer_co_signs_the_open_form_with_their_own_options` and every test that co-signs |
| A document with no enveloped signature | Refused (`xades_co_sign::a_document_without_an_enveloped_signature_is_refused`) |
| Co-signing an enveloping signature: both in a new root the caller names, the XML declaration first, each `ds:Object` referenced as `#<id>` with no `Type` | `xades_co_sign_enveloping::both_signatures_are_wrapped_in_the_new_root_after_the_declaration`, `xades_co_sign_enveloping::the_co_signature_references_the_first_object_without_a_type`, `dss_xades_co_sign::co_signatures_of_enveloping_signatures_match_their_golden_vectors`; DSS validates every signature and AutoFirma verifies them. DSS cannot wrap them in a new root, so they are not compared |
| A new root that declares a default namespace, or is not one element name | Refused before any data to sign (`xades_co_sign_enveloping::a_new_root_that_declares_a_default_namespace_is_refused`, `xades_co_sign_enveloping::a_root_name_that_is_not_one_name_is_refused`) |
| A new root that would change an earlier `ds:SignedInfo`, such as a prefixed one under inclusive C14N | Refused by the same before-and-after rule (`xades_co_sign_enveloping::a_root_that_would_change_an_earlier_signed_info_is_refused`) |
| A later co-signer joins the root that holds the signatures | `xades_co_sign_enveloping::a_third_signer_joins_the_root_that_holds_the_signatures` |
| Co-signing a detached signature over the same content, by its bytes or its digest | `xades_co_sign_detached::a_co_signature_over_the_bytes_covers_the_same_content`, `xades_co_sign_detached::a_co_signature_over_a_digest_covers_the_same_content`, `dss_xades_co_sign::co_signatures_of_detached_signatures_match_their_golden_vectors`; DSS validates every signature and signs the same content to compare with the co-signature |
| Detached references to other content, or a document with no detached signature | Refused (`xades_co_sign_detached::references_to_other_content_are_refused`, `xades_co_sign_detached::a_document_without_a_detached_signature_is_refused`) |
| AutoFirma's enveloping and externally detached signatures | `xades_co_sign_enveloping::autofirmas_enveloping_signature_is_co_signed`, `xades_co_sign_detached::autofirmas_detached_signature_is_co_signed_in_its_root`; DSS validates both signatures, AutoFirma verifies the enveloping one and takes no content for the detached one |
| AutoFirma's enveloped signatures, with its XPath 1.0 filter after `enveloped-signature` | `xades_co_sign::autofirmas_enveloped_signatures_are_co_signed`, `dss_xades_co_sign::co_signatures_of_autofirmas_enveloped_signatures_match_their_golden_vectors`; AutoFirma and DSS verify both signatures. DSS refuses to co-sign them, so they are not compared |
| A tampered copy fails | `dss_xades_co_sign`: the content changed fails both signatures, the co-signer's `SigningTime` changed fails the co-signature alone |
| Countersignatures, enveloped in the target's `UnsignedSignatureProperties` (inserted when missing) or detached last in the root | `xades_countersign`: `an_enveloped_countersignature_goes_in_the_targets_unsigned_signature_properties`, `unsigned_properties_without_signature_properties_get_them_first`, `a_second_enveloped_countersignature_goes_after_the_first`, `a_detached_countersignature_goes_last_in_the_root`, `a_foreign_prefix_for_the_xades_namespace_is_declared_on_what_rades_inserts`; `dss_xades_countersign`, which DSS validates and, enveloped, countersigns to compare |
| Targets from the signer tree, countersignatures included, one data to sign each, by position | `xades_countersign::several_targets_are_countersigned_in_one_operation_matched_by_position`, `xades_countersign::a_countersignature_is_countersigned`, `xades_countersign_refusals::targets_are_checked_before_any_data_to_sign` |
| A target whose `ds:SignatureValue` has no `Id`, or a repeated one | Refused for both forms: rades never adds an `Id` to a foreign element, and with no XPath nothing else names it (`xades_countersign_refusals`) |
| No place for it: a target without qualifying properties (enveloped), a root that is a signature (detached), an empty-element tag | Refused (`xades_countersign_refusals`) |
| Earlier signatures, by the before-and-after rule; an archive time stamp; an inherited `xml:` attribute over the value unless exclusive | Refused (`xades_countersign_refusals`) |
| A detached signature, whose content is outside the document | Countersigned without it: no insertion changes what an external reference covers (`xades_countersign::a_detached_signature_is_countersigned_without_its_content`) |
| AutoFirma's and DSS's signatures and countersignatures | `xades_countersign::autofirmas_and_dsss_signatures_are_countersigned`, `dss_xades_countersign`; DSS validates every signature, AutoFirma verifies them |
| A tampered countersignature fails | `dss_xades_countersign`: the countersigner's `SigningTime` changed fails the countersignatures alone |
| DSS's inclusive countersignatures | DSS 6.5.1 digests the countersigned value wrongly when namespaces other than `ds` are in scope and fails its own countersignature: recorded in `oracles/dss/XadesCountersigns.java`, no workaround in rades |

## TS 119 134-2

| Cases | Covered by |
| --- | --- |
| `XAdES/BB/1..17` but `/6`, `/8`, `/9` | The rows above, as the tickets of #255 land; `/13` with a claimed role: `dss_xades_bb::a_production_place_and_claimed_roles_match_their_golden_vector` |
| `XAdES/BB/6`, `/8`, `/9` | Excluded: attribute certificates and signed assertions, read raw (#255) |
| `XAdES/BT/1..4` | #274 |
| `XAdES/AUG/*` | Excluded: they end at B-LTA (M14, M15) |
| Negative cases | About validating a foreign signature: M13 (`docs/roadmap.md`) |
