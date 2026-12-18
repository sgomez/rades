# FacturaE requirements matrix

The signature of a FacturaE invoice, from policy v3.1 §1 and the signature rule of the FacturaE schemas, for spec #317. ETSI publishes no test cases for FacturaE, so this table is the whole list. Each row names the test that covers it, the issue that will, or the reason it is excluded. Tests are `file::test` under `tests/`; DSS validates every golden vector of `tests/xades`, AutoFirma verifies them, and `oracles/dss/CompareXades.java` has DSS sign the same invoice (`oracles/README.md`).

The recipe is baseline: it writes only V2 properties, so the rows of [the XAdES matrix](xades-bb-matrix.md) hold for it too.

| Item | Covered by |
| --- | --- |
| Enveloped, `URI=""`, `enveloped-signature` then C14N 1.0 | `xades_facturae::the_invoice_the_key_info_and_the_signed_properties_are_referenced_in_that_order`, `dss_xades_facturae::an_invoice_signed_with_no_role_matches_its_golden_vectors` |
| One `ds:Signature`, the last child of `Facturae` | `xades_facturae::the_signature_is_the_last_child_of_facturae_and_the_rest_of_the_invoice_keeps_its_bytes` |
| An invoice already signed refused | `xades_facturae::a_signed_invoice_is_refused`, `xades_facturae::an_invoice_holding_any_signature_is_refused_even_a_foreign_one` |
| Inclusive C14N 1.0 for `SignedInfo` and for the invoice, `KeyInfo` and `SignedProperties` references, with no option | `xades_facturae::signed_info_is_canonicalized_with_inclusive_c14n_1_0`, `xades_facturae::the_invoice_the_key_info_and_the_signed_properties_are_referenced_in_that_order` |
| `KeyInfo` with the signer certificate in `X509Data`, signed, with its own reference; the `SignedProperties` reference last | `xades_facturae::the_invoice_the_key_info_and_the_signed_properties_are_referenced_in_that_order`, `xades_facturae::the_signature_is_under_policy_3_1_with_the_signer_certificate_in_key_info`; DSS puts the `KeyInfo` reference last, an accepted difference (#239) |
| `SignaturePolicyIdentifier`: the v3.1 URI and its SHA-1 hash | `xades_facturae::the_signature_is_under_policy_3_1_with_the_signer_certificate_in_key_info` |
| `SigningTime`, `SigningCertificateV2` without `IssuerSerialV2` | `xades_facturae::only_the_properties_the_recipe_fixes_are_written`; DSS writes `IssuerSerialV2`, an accepted difference |
| `DataObjectFormat` `text/xml` for the invoice, and one for `KeyInfo` | `xades_facturae::the_invoice_is_text_xml_and_the_key_info_has_its_own_data_object_format` |
| No commitment type, production place, content time stamp, role or empty `UnsignedProperties` when none is given | `xades_facturae::only_the_properties_the_recipe_fixes_are_written` |
| The rest of the invoice's bytes untouched; what rades adds in the invoice's encoding | `xades_facturae::the_signature_is_the_last_child_of_facturae_and_the_rest_of_the_invoice_keeps_its_bytes`, `xades_facturae::what_rades_adds_is_in_the_invoices_encoding` |
| The same inputs give the same bytes | `xades_facturae::the_same_inputs_give_the_same_bytes` |
| The signer's role, `emisor`, `receptor` or `tercero` in `SignerRoleV2/ClaimedRoles`; at most one, and none written when not given | `xades_facturae::each_role_is_written_in_spanish_in_signer_role_v2`, `xades_facturae::the_last_role_given_replaces_the_previous_one`, `dss_xades_facturae::an_invoice_signed_with_each_role_matches_its_golden_vectors` |
| An AutoFirma invoice read with its policy and role | `xades_read::an_autofirma_facturae_invoice_reads_the_facturae_policy_and_its_role` |
| Versions 3.2 and 3.2.1 signed as 3.2.2 | `xades_facturae::the_versions_3_2_and_3_2_1_are_signed_as_3_2_2_is`, `dss_xades_facturae::an_invoice_of_3_2_and_3_2_1_matches_its_golden_vectors`, `dss_xades_facturae::a_3_2_invoice_signed_with_a_role_matches_its_golden_vectors`, `dss_xades_facturae::a_time_stamped_3_2_1_invoice_matches_its_golden_vectors` |
| A root that is not `Facturae` of 3.2, 3.2.1 or 3.2.2 refused | `xades_facturae::a_root_that_is_not_facturae_is_refused` |
| Versions 3.0 and 3.1 refused, by name | `xades_facturae::versions_3_0_and_3_1_are_refused_by_name` |
| RSA-PSS and SHA-3 refused; RSA PKCS#1 v1.5 and ECDSA with SHA-256, SHA-384 and SHA-512 signed | `xades_facturae::rsa_pss_and_sha_3_are_refused`, `xades_facturae::rsa_pkcs1_and_ecdsa_sign_with_sha_256_384_and_512` |
| An inherited `xml:` attribute on the root refused | `xades_facturae::an_inherited_xml_attribute_on_the_root_is_refused` |
| The invoice is not validated against its schema beyond its root (#240) | Not tested: nothing is checked |
| B-T: the ordinary augmentation with inclusive C14N 1.0 for the time stamp, no entry point of its own; FACe's list does not include B-T and neither VALIDe nor FACe has been tried with it | `dss_xades_facturae::a_time_stamped_invoice_matches_its_golden_vectors`; the recipe's documentation (`sign_facturae`) |
| A co-signature refused, since the form is `Alone`; the policy describes no countersignature and `Document::countersign` is not blocked | `xades_facturae::a_co_signature_of_a_facturae_invoice_is_refused`; the recipe's documentation (`sign_facturae`) |
