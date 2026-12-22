# PAdES validation matrix

The negative cases that [the PAdES matrix](pades-bb-matrix.md) leaves out, and the changes after a signature. Tests are `file::test` under `tests/`.

## TS 119 144-2: negative cases

What `pades::Document::validate` finds of each, at the current time and with no trust anchor (`docs/roadmap.md`, M13a and M13b). The CMS of a PDF is judged by the code CAdES is, so some tests are of CAdES.

| Case | What is wrong | Covered by |
| --- | --- | --- |
| `PAdES/BBN/1` | The signature is not over the bytes of the `/ByteRange` | `manifest_agreement::rades_agrees_with_dss_on_every_line_but_those_pending` (`bb-rsa-sha256-tampered-content`) |
| `PAdES/BBN/2`, `PAdES/BTN/6` | An untrusted signing certificate or TSA | rades has no trust anchor, so every chain is missing: `cades_validate::a_correct_signature_of_every_algorithm_only_lacks_its_chain`, `cades_validate_time_stamps::a_correct_time_stamp_says_who_stamped_and_when_and_only_lacks_its_chain` |
| `PAdES/BBN/3` | An expired signing certificate | `cades_acceptance::an_expired_certificate_is_out_of_bounds_now` |
| `PAdES/BBN/4`, `/5`, `PAdES/BTN/2`, `/4`, `/7` | A revoked or suspended certificate | M14 |
| `PAdES/BBN/6` | A wrong `/ByteRange` (V-28) | `pades_validate::a_byte_range_that_does_not_cover_all_but_the_contents_is_a_format_failure`, `pades_validate::a_dictionary_outside_what_it_covers_is_a_format_failure` |
| `PAdES/BTN/1` | A signing certificate expired at the time of the time stamp | `cades_validate_chronology::a_certificate_expired_at_a_content_time_stamp_is_judged_at_its_gen_time` for a content time stamp; at that of a signature time stamp, M16 |
| `PAdES/BTN/3` | The time stamp is over another signature value | `cades_validate_time_stamps::a_time_stamp_over_something_else_is_a_hash_failure_of_the_token_only` |
| `PAdES/BTN/5` | An expired TSA certificate | `cades_validate_time_stamps::an_expired_tsa_certificate_is_out_of_bounds_now_whatever_the_time_it_claims` |

## Changes after a signature (V-28, O-24)

TS 119 144-2 has no case for them. How each is judged is in ADR-0009.

| Requirement | Covered by |
| --- | --- |
| Each change is allowed or not by the certification of the signature or, without one, the general rule (EN 319 142-1 §5.4; ISO 32000-1 §12.8.2.2) | `pades_validate_changes::each_kind_of_change_is_judged_by_its_row_and_the_column_of_the_signature`, `pades_validate_changes::what_a_certification_forbids_matches_its_golden_vectors`, `pades_validate_annotations::an_annotation_is_allowed_from_p_3_on_and_without_a_certification`, `pades_validate_active::no_certification_allows_any_of_them`, `pades_validate_fields::fields_filled_in_redrawn_or_added_match_their_golden_vectors`, `pades_validate_fields::a_change_to_xfa_data_that_a_certification_forbids_matches_its_golden_vector` |
| A change to a field that a `FieldMDP` or the `/Lock` of its signature reaches, or one that the `/P` of the `/Lock` does not allow, is not allowed (ISO 32000-1 §12.7.4.5, §12.8.2.4) | `pades_validate_locks::a_change_to_a_field_that_a_lock_reaches_is_a_finding`, `pades_validate_locks::a_change_that_does_not_name_its_field_breaks_the_lock_that_reaches_it`, `pades_validate_locks::a_change_to_what_two_fields_share_is_held_against_the_lock_of_each`, `pades_validate_locks::the_p_of_a_lock_allows_what_that_of_a_certification_does`, `pades_validate_locks::signing_in_a_locked_field_is_a_finding_but_not_a_document_time_stamp` |
| No change hides another that meets it in one object, nor is told as another | `pades_revisions_crossed::a_field_under_another_number_does_not_leave_its_page_in_silence`, `pades_revisions_crossed::a_widget_of_no_field_under_the_old_number_of_one_is_an_annotation`, `pades_revisions_crossed::a_script_in_an_annotation_hides_no_action_of_another`, `pades_revisions_crossed::what_an_annotation_shares_with_a_script_or_a_file_is_compared_there_too`, `pades_revisions_crossed::the_stamp_of_a_signature_that_is_also_an_annotation_is_still_of_the_signature`, `pades_revisions_crossed::annotations_with_the_same_key_do_not_exchange_what_they_run_in_silence`, `pades_revisions_crossed::hiding_another_annotation_with_the_same_key_is_a_change`, `pades_revisions_crossed::the_target_of_an_action_that_hides_nothing_is_compared_by_what_it_holds`, `pades_revisions_crossed::an_action_does_not_change_when_the_annotation_it_names_moves_or_goes`, `pades_revisions_crossed::an_action_does_not_change_when_the_field_it_names_is_filled_in`, `pades_revisions_crossed::an_action_changes_with_its_target_only_if_that_is_now_something_else`, `pades_revisions_targets::an_action_does_not_change_when_a_field_in_its_array_is_filled_in`, `pades_revisions_targets::an_action_whose_array_names_another_target_is_a_change` |
| A page added, removed or altered is never allowed | `pades_validate_pages::a_page_added_removed_or_altered_is_never_allowed` |
| An earlier signature or certification altered or removed is never allowed | `pades_validate_earlier::no_certification_allows_what_a_revision_does_to_an_earlier_signature`, `pades_validate_earlier::an_altered_certification_is_judged_by_what_it_was`, `pades_validate_earlier::a_replaced_stamp_is_a_finding_though_the_signature_verifies` |
| Only the signatures before a change have its finding | `pades_validate_changes::only_what_came_before_a_change_has_its_finding`, `pades_co_sign_changes::a_document_time_stamp_over_a_change_leaves_the_finding_on_what_came_before`, `pades_co_sign_changes::augmenting_over_a_change_leaves_the_finding_on_what_came_before` |
| A revision that cannot be analysed is a finding | `pades_validate_unread::a_damaged_revision_in_the_middle_hides_neither_itself_nor_the_next`, `pades_validate_unread::a_damaged_revision_at_the_end_is_a_finding_without_a_sub_indication`, `pades_validate_unread::bytes_after_the_last_revision_that_form_none_are_not_analysed` |
| The changes can be asked for before co-signing, and do not stop it (O-24) | `pades_co_sign_changes::a_change_that_is_not_allowed_does_not_stop_the_co_signature`, `pades_co_sign_changes::what_forbids_signing_is_refused_over_a_change_that_is_not_allowed_too` |
| What rades writes raises no finding where rades allowed it | `manifest_agreement::changes::no_change_that_was_allowed_has_a_finding` |
