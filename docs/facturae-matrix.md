# FacturaE requirements matrix

The signature of a FacturaE invoice, from policy v3.1 §1 and the signature rule of the FacturaE schemas, for spec #317. ETSI publishes no test cases for FacturaE, so this table is the whole list. Each row names the test that covers it, the issue that will, or the reason it is excluded. Tests are `file::test` under `tests/`; DSS validates every golden vector of `tests/xades`, AutoFirma verifies them, and `oracles/dss/CompareXades.java` has DSS sign the same invoice (`oracles/README.md`).

The recipe is baseline: it writes only V2 properties, so the rows of [the XAdES matrix](xades-bb-matrix.md) hold for it too.

| Item | Covered by |
| --- | --- |
| Enveloped, `URI=""`, `enveloped-signature` then C14N 1.0 | `xades_facturae::the_invoice_the_key_info_and_the_signed_properties_are_referenced_in_that_order`, `dss_xades_facturae::an_invoice_signed_with_no_role_matches_its_golden_vectors` |
| One `ds:Signature`, the last child of `Facturae` | `xades_facturae::the_signature_is_the_last_child_of_facturae_and_the_rest_of_the_invoice_keeps_its_bytes` |
| An invoice already signed refused | `xades_facturae::a_signed_invoice_is_refused` |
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
| B-T: the ordinary augmentation with inclusive C14N 1.0 for the time stamp, no entry point of its own; FACe's list does not include B-T and no validator has been tried with it | `dss_xades_facturae::a_time_stamped_invoice_matches_its_golden_vectors`; the recipe's documentation (`sign_facturae`) |
| A co-signature refused, since the form is `Alone`; the policy describes no countersignature and `Document::countersign` is not blocked | `xades_facturae::a_co_signature_of_a_facturae_invoice_is_refused`; the recipe's documentation (`sign_facturae`) |
