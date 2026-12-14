# PAdES B-B and B-T requirements matrix

The creation side of PAdES B-B and B-T, from ETSI TS 119 144-2 (`PAdES/BB` and `PAdES/BT`) and TS 119 144-4 (assertions of clauses 5 and 6), as ADR-0001 asks. Each row names the test that covers it or the reason it is excluded. Tests are `file::test` under `tests/`.

Obligation is that of a generator at the level of the row, from EN 319 142-1 §6.3 Table 1.

Both levels are complete: no row is open, and the exclusions are `PAdES/BB/5`, `/6` and `/7`, with the PAdES-E profiles and `adbe.*` signatures left out by the spec (#139). The ETSI conformance checker reports no error on any signature: see [the oracles](../oracles/README.md#etsi-signatures-conformance-checker).

The rows for encrypted PDFs (EN 319 142-1 §5.5) are in [their own matrix](pades-encrypted-matrix.md).

Rows of the negative cases `PAdES/BBN/1..6` and `PAdES/BTN/1..7` are about validating a foreign signature: M13 (`docs/roadmap.md`).

## TS 119 144-2: interoperability cases

| Case | Obligation | What it signs | Covered by |
| --- | --- | --- | --- |
| `PAdES/BB/1` | shall | The mandatory entries and attributes only | `pades_bb::the_signature_dictionary_has_the_entries_of_a_b_b_and_no_other`, `pades_bb::the_signed_attributes_are_those_of_a_b_b_over_the_covered_bytes`, `pades_bb::every_algorithm_matches_its_golden_vector`, `pades_bb::every_place_of_the_form_matches_its_golden_vector`; DSS judges the same files (`tests/pades/manifest.tsv`) |
| `PAdES/BB/2` | may | Optional entries of the signature dictionary | `pades_options::the_texts_are_in_the_dictionary_and_read_back`, `pades_options::each_text_works_alone`, `pades_options::texts_outside_pdf_doc_encoding_are_utf16_and_read_back`, `pades_options::every_option_matches_its_golden_vector`; DSS signs the same inputs (`ComparePades`) |
| `PAdES/BB/3` | may | `content-time-stamp` | `pades_content_time_stamp::the_token_covers_the_bytes_of_the_byte_range_and_the_attribute_is_signed`, `pades_content_time_stamp::every_content_time_stamp_matches_its_golden_vector`; DSS signs the same inputs with the same token (`ComparePades`, `bb-content`) |
| `PAdES/BB/4` | may | `signer-attributes-v2` with a claimed attribute | `pades_options::claimed_roles_a_commitment_and_a_policy_read_back`, `pades_options::every_option_matches_its_golden_vector` |
| `PAdES/BB/5` | may | `signer-attributes-v2` with a certified attribute | Excluded: CAdES does not create them either (spec #139) |
| `PAdES/BB/6` | shall not | A policy together with `/Reason` | Excluded: EN 319 142-1 Table 1 (m) forbids it; the error is `pades_options::a_reason_next_to_a_policy_or_a_commitment_is_refused_before_any_data_to_sign` |
| `PAdES/BB/7` | may | SHA-1 | Excluded: never created, as in CAdES (spec #139) |
| `PAdES/BT/1` | shall | The mandatory attributes and one `signature-time-stamp` | `pades_time_stamp::a_time_stamp_goes_in_the_reserved_space_and_changes_nothing_else`, `pades_time_stamp::every_signature_time_stamp_matches_its_golden_vector`; DSS signs the same inputs with the same tokens (`ComparePades`) |
| `PAdES/BT/2` | may | The same with a claimed attribute | `pades_time_stamp::every_signature_time_stamp_matches_its_golden_vector` (`bt-roles`) |
| `PAdES/BT/3` | may | The same with a policy and a commitment type | `pades_time_stamp::every_signature_time_stamp_matches_its_golden_vector` (`bt-policy`) |
| `PAdES/BT/4` | may | The same with a `content-time-stamp` | `pades_content_time_stamp::it_goes_with_a_signature_time_stamp_a_policy_a_commitment_type_and_roles`, `pades_content_time_stamp::every_content_time_stamp_matches_its_golden_vector` (`bt-content`, `bt-content-all`); DSS signs the same inputs (`ComparePades`) |

## TS 119 144-4: assertions on a generator

| Assertion | Obligation | Requirement | Covered by |
| --- | --- | --- | --- |
| `PAdES_BS/SDM/1` | shall | The claimed signing time in `/M` | `pades_bb::the_signing_time_is_a_date_in_utc` |
| `PAdES_BB/SDL/1` | may | `/Location` | `pades_options::the_texts_are_in_the_dictionary_and_read_back` |
| `PAdES_BB/SDR/1`, `/2` | shall | No `/Reason` next to a policy or a commitment type | `pades_options::a_reason_next_to_a_policy_or_a_commitment_is_refused_before_any_data_to_sign`, `pades_options::a_policy_and_a_commitment_without_a_reason_are_in` |
| `PAdES_BB/SDC/1` | shall | The CMS signature in `/Contents` | `pades_bb::the_signed_attributes_are_those_of_a_b_b_over_the_covered_bytes`, `pades_bb::unused_space_is_zeros` |
| `PAdES_BB/SDCERT/1` | shall | No `/Cert` | `pades_bb::the_signature_dictionary_has_the_entries_of_a_b_b_and_no_other` |
| `PAdES_BB/SDSF/1` | shall | `/SubFilter` is `ETSI.CAdES.detached` | `pades_bb::the_signature_dictionary_has_the_entries_of_a_b_b_and_no_other` |
| `PAdES_BB/SDF/1` | shall | `/Filter` present | `pades_bb::the_signature_dictionary_has_the_entries_of_a_b_b_and_no_other` |
| `PAdES_BB/SDBR/1`, `/2` | shall | `/ByteRange` covers the whole file but the `/Contents` value | `pades_bb::the_byte_range_covers_all_but_the_contents_with_their_delimiters` |
| `PAdES_BB/SDNAME/1` | may | `/Name` | `pades_options::the_texts_are_in_the_dictionary_and_read_back` |
| `PAdES_BB/SDCI/1` | may | `/ContactInfo` | `pades_options::the_texts_are_in_the_dictionary_and_read_back` |
| `PAdES_BB/CER/1` | shall | The signing certificate embedded | `pades_bb::the_chain_is_embedded_on_request_without_duplicates` |
| `PAdES_BB/CER/2` | should | All certificates for path building embedded | `pades_bb::the_chain_is_embedded_on_request_without_duplicates`, `pades_bb::every_option_matches_its_golden_vector` |
| `PAdES_BB/ESS/1`, `/3`, `/4` | shall | `signing-certificate-v2` present | `pades_bb::the_signed_attributes_are_those_of_a_b_b_over_the_covered_bytes` |
| `PAdES_BB/ESS/2` | shall if SHA-1 | `signing-certificate` v1 with SHA-1 | Excluded with `PAdES/BB/7` |
| `PAdES_BB/MD/1` | shall | `message-digest` present | `pades_bb::the_signed_attributes_are_those_of_a_b_b_over_the_covered_bytes` |
| `PAdES_BB/CTY/1`, `/2` | shall | `content-type` present, and `id-data` | `pades_bb::the_signed_attributes_are_those_of_a_b_b_over_the_covered_bytes` |
| `PAdES_BB/SPID/1` | may | `signature-policy-identifier` | `pades_options::claimed_roles_a_commitment_and_a_policy_read_back`, `pades_options::every_option_matches_its_golden_vector` |
| `PAdES_BS/CMSST/1` | shall | No `signing-time` attribute | `pades_bb::the_signed_attributes_are_those_of_a_b_b_over_the_covered_bytes` |
| `PAdES_BB/CS/1` | shall | No countersignature | `pades_bb::the_signed_attributes_are_those_of_a_b_b_over_the_covered_bytes` |
| `PAdES_BB/CR/1`, `PAdES_BB/CI/1`, `PAdES_BB/CH/1`, `PAdES_BB/SL/1` | shall | No `content-reference`, `content-identifier`, `content-hints` or `signer-location` | `pades::Options` has none of them; `pades_bb::the_signed_attributes_are_those_of_a_b_b_over_the_covered_bytes` |
| `PAdES_BB/CTI/1` | shall | No `commitment-type-indication` next to `/Reason` | `pades_options::a_reason_next_to_a_policy_or_a_commitment_is_refused_before_any_data_to_sign` |
| `PAdES_BB/SA/1` | may | `signer-attributes-v2` | `pades_options::claimed_roles_a_commitment_and_a_policy_read_back` |
| `PAdES_BB/CTS/1` | may | `content-time-stamp` | `pades_content_time_stamp::the_token_covers_the_bytes_of_the_byte_range_and_the_attribute_is_signed`, `pades_content_time_stamp::every_content_time_stamp_matches_its_golden_vector`; DSS signs the same inputs with the same token (`ComparePades`, `bb-content`); `pades_content_time_stamp::the_data_to_sign_changes_and_the_pdf_is_the_same_but_for_the_reserved_space`, `pades_content_time_stamp::a_token_for_other_content_is_refused`, `pades_content_time_stamp::a_token_that_does_not_fit_the_allowance_gives_both_sizes`, `pades_content_time_stamp::another_digest_than_the_signatures_is_accepted` (DSS cannot judge another digest) |
| `PAdES_BS/TT/1` | shall at B-T | A signature time stamp or a document time stamp | `pades_time_stamp::every_signature_time_stamp_matches_its_golden_vector`, `pades_document_time_stamp::a_document_time_stamp_is_a_new_invisible_field_with_only_its_own_entries` |
| `PAdES_BB/STS/1` | may | `signature-time-stamp` | `pades_time_stamp::the_request_covers_the_signature_value_of_the_field`, `pades_time_stamp::a_time_stamp_goes_in_the_reserved_space_and_changes_nothing_else`, `pades_time_stamp::a_signature_takes_a_second_time_stamp`, `pades_time_stamp::a_token_for_another_signature_value_is_refused` |
| `PAdES_BB/DTS/1` | may | A document time stamp | `pades_document_time_stamp::a_document_time_stamp_is_a_new_invisible_field_with_only_its_own_entries`, `pades_document_time_stamp::it_goes_over_a_pdf_with_cross_reference_streams`, `pades_document_time_stamp::one_signature_can_have_both_routes` |

## EN 319 142-1 and ISO 32000-1: what those documents do not test

| Requirement | Obligation | Covered by |
| --- | --- | --- |
| A signature goes in an incremental update, with the earlier bytes untouched | shall | `pades_sign::a_signature_goes_in_a_new_field_of_a_new_revision`, `pades_bb::the_signature_reads_back_as_what_was_signed`, `pades_sign::the_revision_ends_in_a_table_of_its_objects`, `pades_sign::a_revision_starts_on_a_line_of_its_own`, `pades_sign::objects_keep_their_generation_and_numbers_in_use_are_not_taken`, `pades_sign::what_the_revision_rewrites_keeps_its_values` |
| The revision ends in a cross-reference section of the same kind as the newest one, a table in hybrids (ISO 32000-1 §7.5.8) | shall | `pades_sign_streams::after_a_cross_reference_stream_the_revision_ends_in_an_uncompressed_one`, `pades_sign_streams::after_a_hybrid_the_revision_ends_in_a_table`, `pades_sign_streams::the_newest_section_decides_the_kind_and_not_its_trailer`, `pades_sign_streams::a_linearized_pdf_gets_a_revision_after_its_first_section`, `pades_sign_streams::a_signed_pdf_can_be_signed_again`, `pades_sign_streams::the_number_of_the_cross_reference_stream_counts_against_the_limit`, `pades_sign_streams::every_structure_matches_its_golden_vector` |
| The catalog, the form and the page may be in object streams (ISO 32000-1 §7.5.7) | shall | `pades_sign_streams::the_catalog_the_form_and_the_page_may_be_in_object_streams` |
| No `cms-algorithm-protection` (§6.3) | shall | `pades_bb::the_signed_attributes_are_those_of_a_b_b_over_the_covered_bytes` |
| The second half of `/ID` changes with the file | should | `pades_sign::the_second_half_of_the_id_follows_the_content` |
| The signature field is in the form and on a page | shall | `pades_sign::the_field_is_invisible_and_on_the_first_page`, `pades_sign::the_form_may_be_missing_direct_or_referenced`, `pades_sign::the_annotations_of_the_page_may_be_missing_direct_or_referenced`, `pades_sign::an_array_shared_by_the_form_and_the_page_gets_the_field_once`, `pades_sign::the_first_page_is_found_in_the_page_tree` |
| A field name is not repeated | shall | `pades_sign::the_field_takes_the_name_given_or_the_first_free_one`, `pades_sign::a_name_in_use_is_refused`, `pades_sign::a_name_that_cannot_be_a_partial_one_is_refused` |
| `/Extensions` declares `/ADBE` level 8 in a PDF 1.7 file, keeping those of other developers | shall | `pades_extensions::a_pdf_1_7_declares_adobes_extension_level_8`, `pades_extensions::the_extensions_of_other_developers_stay`, `pades_extensions::an_extensions_dictionary_of_its_own_object_is_changed_in_place`, `pades_extensions::the_catalog_is_written_once_with_the_form_and_the_extensions` |
| Nothing is declared when `/ADBE` or `/ESIC` is there | shall | `pades_extensions::an_adbe_or_an_esic_already_there_is_left_alone` |
| The version is the later of the header and the catalog, and is never raised | shall | `pades_extensions::the_later_of_the_header_and_the_catalog_decides`, `pades_extensions::the_version_is_never_raised` |
| Files below 1.7 and PDF 2.0 files get no extension; PDF 2.0 is signed under the 1.7 rules with no level claimed (F-24) | shall | `pades_extensions::files_below_1_7_and_pdf_2_0_files_get_no_extension` |
| A B-B fits in the space reserved whatever its signature value; time stamps need an allowance, and one that does not fit gives both sizes | shall | `pades_time_stamp::a_b_b_fits_without_allowance_whatever_its_signature_value`, `pades_time_stamp::the_allowance_adds_to_the_space_of_a_b_b`, `pades_time_stamp::a_time_stamp_that_does_not_fit_gives_both_sizes` |
| A time stamp is never added to a signature that a later signature or document time stamp covers | shall | `pades_time_stamp::a_signature_that_a_later_one_covers_is_refused`, `pades_time_stamp::the_last_signature_is_stamped_and_the_ones_it_covers_stay_as_they_were`, `pades_time_stamp::a_later_revision_that_is_not_signed_does_not_matter` |
| A document time stamp is exempt from the certification and the locks (EN 319 142-1 §5.4.3) | shall | `pades_document_time_stamp::it_goes_through_a_certification_against_any_change_and_a_lock` |
| A document time stamp is refused on a PDF with no signature (TS 119 142-3 is out of scope), and a token that does not fit gives both sizes | shall | `pades_document_time_stamp::a_pdf_with_no_signature_is_refused`, `pades_document_time_stamp::a_token_that_does_not_fit_gives_both_sizes` |
| A token for other data is refused; earlier signatures keep their bytes | shall | `pades_document_time_stamp::a_token_for_other_data_is_refused`, `pades_document_time_stamp::a_signature_a_document_time_stamp_and_another_signature_keep_the_earlier_bytes` |
| A signature of another program takes a time stamp in the space it has left | may | `pades_time_stamp::a_signature_of_another_program_is_stamped_if_it_has_space_left`, `pades_time_stamp::a_byte_range_that_does_not_leave_out_just_the_contents_is_refused` |
| The first signature may certify the PDF, with `DocMDP` and a `/P` of 1, 2 or 3 in `/Reference` and `/Perms` in the catalog (ISO 32000-1 §12.8.2.2, §12.8.4) | may | `pades_certification::a_certification_is_in_the_signature_and_in_the_catalog_and_reads_back`, `pades_certification::the_other_permissions_of_the_catalog_stay`, `pades_certification::a_level_outside_the_standard_is_not_written`, `pades_certification::every_certification_matches_its_golden_vector` |
| Only the first signature certifies (ISO 32000-1 §12.8.2.2) | shall | `pades_certification::a_pdf_with_a_signature_or_a_document_time_stamp_is_not_certified` |
| A signature respects the certification of the PDF (ISO 32000-1 §12.8.2.2) | shall | `pades_certification::a_certification_that_allows_signing_is_followed_by_signatures`, `pades_certification::a_certification_that_forbids_signing_is_respected_wherever_it_is`, `pades_certification::the_signature_that_perms_names_does_not_hide_another_that_forbids_signing` |
| Signing a field with a `/Lock` applies it with a `FieldMDP` reference, whose `/Data` is the catalog (ISO 32000-1 §12.7.4.5, §12.8.2.4) | shall | `pades_locks::a_lock_is_copied_to_the_reference_of_the_signature`, `pades_locks::the_values_of_the_lock_may_be_references_and_are_written_direct`, `pades_locks::a_certification_in_a_field_with_a_lock_has_both_references`, `pades_locks::a_damaged_lock_is_not_signed`, `pades_locks::every_lock_matches_its_golden_vector`, `pades_locks::a_certification_in_a_field_with_a_lock_matches_its_golden_vector`, `pades_locks::tampered_copies_match_their_golden_vectors` |
| A signature respects the fields locked by earlier ones, with a `FieldMDP` or the `/Lock` of their field (ISO 32000-1 §12.7.4.5, §12.8.2.4) | shall | `pades_locks::a_field_locked_by_an_earlier_signature_is_refused_and_no_other`, `pades_locks::the_first_free_name_is_one_that_no_lock_reaches`, `pades_locks::a_field_that_the_lock_reaches_is_refused_whatever_its_name`, `pades_locks::every_lock_of_a_signed_field_counts`, `pades_locks::the_lock_of_an_empty_field_has_no_effect_until_it_is_signed`, `pades_locks::a_damaged_lock_of_a_signed_field_lets_the_pdf_open_but_not_be_signed` |
| A signed field whose `/Lock` has `/P` 1 allows no later signature (Adobe Supplement to ISO 32000, extension level 3) | shall | `pades_locks::a_signed_field_whose_lock_allows_no_changes_stops_any_later_signature` |
| A visible signature is the widget of its field, with a `/Rect` that has area and a normal appearance (ISO 32000-1 §12.5.5, §12.7.4.5) | may | `pades_stamp::the_text_is_in_the_widget_of_a_new_field_on_the_page_given`, `pades_stamp::a_stamp_that_cannot_be_drawn_is_refused_before_any_data_to_sign`, `pades_stamp::every_stamp_matches_its_golden_vector`, `pades_stamp::a_copy_with_its_appearance_tampered_matches_its_golden_vector`; DSS signs the same inputs (`ComparePades`) |
| The appearance reads upright on a page with a `/Rotate` (ISO 32000-1 §8.10.1, §12.5.5) | may | `pades_stamp::the_appearance_is_turned_back_on_a_turned_page`, `pades_stamp::every_stamp_matches_its_golden_vector` |
| The text is in a standard font with `WinAnsiEncoding` (ISO 32000-1 §9.6.2.2, annex D) | may | `pades_stamp::the_font_is_courier_not_embedded`, `pades_stamp::characters_take_their_win_ansi_code_or_a_question_mark` |
| The rubric is a JPEG embedded as it comes with `DCTDecode`, once, drawn centred and as large as the box allows with its proportions kept (ISO 32000-1 §8.9.5, §7.4.8) | may | `pades_rubric::the_jpeg_is_embedded_as_it_comes_and_drawn_as_large_as_the_box_allows_and_centred`, `pades_rubric::the_rubric_is_behind_the_text`, `pades_rubric::the_rubric_is_drawn_upright_on_a_turned_page`, `pades_rubric::the_jpeg_is_in_the_pdf_once_whatever_its_use`, `pades_rubric::every_rubric_matches_its_golden_vector`, `pades_rubric::a_copy_with_its_rubric_tampered_matches_its_golden_vector`; DSS signs the same inputs (`ComparePades`) |
| Only 8-bit gray and three-component JPEGs, baseline or progressive, are drawn; CMYK and the kinds that PDF lacks are errors (ISO 32000-1 §7.4.8) | may | `pades_rubric::gray_and_three_component_jpegs_are_accepted_baseline_or_progressive`, `pades_rubric::a_rubric_that_cannot_be_embedded_is_refused_before_any_data_to_sign`, `pades_rubric::a_frame_that_is_not_8_bits_or_not_gray_or_three_components_is_refused` |
| A stamp on more pages is a locked, printable and named `/Stamp` annotation in each (ISO 32000-1 §12.5.6.12), which an earlier `DocMDP` or `/Lock` with `/P` 2 forbids (§12.8.2.2) | may | The tests of `pades_stamp_copies`; DSS signs the same inputs, without the copies (`ComparePades`) |
| A visible signature and a document time stamp after a signature or a certification with `/P` 2 or 3 leave them as they were (ISO 32000-1 §12.8.2.2) | shall | `pades_combined::a_visible_signature_and_a_time_stamp_over_a_signed_pdf_keep_the_earlier_ones`; DSS warns of none (`just oracles`) |
