# XAdES internally detached and the insertion point

Rows of [the B-B matrix](xades-bb-matrix.md) for spec #255. Tests are `file::test` under `tests/`.

| Item | Covered by |
| --- | --- |
| Internally detached through `Document`, the packaging still with no default | `xades_internally_detached::the_signature_references_the_element_and_digests_its_canonical_form`, `dss_xades_internally_detached::internally_detached_signatures_match_their_golden_vectors` |
| An element named by `xml:id` or any `id` attribute; a missing or repeated one refused | `xades_internally_detached::an_element_is_named_by_any_attribute_whose_local_name_is_id`, `xades_internally_detached::a_missing_identifier_is_refused`, `xades_internally_detached::a_repeated_identifier_is_refused` |
| The signature as the last child of a named element, in enveloped and internally detached | `xades_internally_detached::the_signature_goes_as_the_last_child_of_the_named_element`, `xades_internally_detached::an_enveloped_signature_goes_as_the_last_child_of_the_named_element` |
| A signature inside what it signs, or inside a signature, refused; an empty element that is not the root refused as the insertion point | `xades_internally_detached::a_signature_inside_what_it_signs_is_refused`, `xades_internally_detached::the_root_cannot_be_signed_with_the_signature_in_it`, `xades_internally_detached::an_empty_element_that_is_not_the_root_is_refused_as_the_insertion_point`, `xades_internally_detached::a_reference_into_a_signature_is_refused` |
| Free functions have no open document to place a signature in | Refused (`xades_internally_detached::a_packaging_with_no_open_document_refuses_an_insertion_point`) |
| The inherited `xml:` attribute rule on the ancestors of the signed element | `xades_internally_detached::an_inherited_xml_attribute_of_the_signed_elements_ancestors_is_refused_by_name` |
| Co-signing an internally detached signature, earlier signatures protected, AutoFirma's detached fixture included | `xades_internally_detached::a_second_signer_co_signs_the_same_element`, `xades_internally_detached::a_co_signature_that_would_change_what_an_earlier_reference_covers_is_refused`, `xades_internally_detached::co_signing_needs_an_internally_detached_signature_over_that_element`, `xades_internally_detached::autofirmas_internally_detached_signature_is_co_signed_keeping_its_bytes`, `dss_xades_internally_detached::co_signatures_of_internally_detached_signatures_match_their_golden_vectors` |
| AutoFirma 1.8.2 cannot resolve a target named by `xml:id`, so @firma receivers cannot verify such a signature; one named by `Id` verifies | Known gap: `tests/xades/manifest-autofirma.tsv` skips the `xml:id` vectors, `age-internally-detached.xml` (`Id`) stays judged |
