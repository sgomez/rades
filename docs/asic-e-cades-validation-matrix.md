# ASiC-E with CAdES validation matrix

What `asic::Container::validate` judges of the form, from EN 319 162-1 V1.1.1 (P1), EN 319 162-2 V1.1.1 (P2) and TS 119 164-3 V1.1.1; the research is in `docs/research/asic-e-cades-validation.md` on the branch `research/asic-e-cades-validation` (#584). Each row names its test or the reason it has none. Tests are `file::test` under `tests/`, but for those given by their path. Creating the form is M5b.

The findings of the form are M13d's and the chain and verdict M16a's (`docs/roadmap.md`), the same as in every format. The CMS is judged by the code of CAdES, so a case that only concerns it may name a CAdES test. A case of `tests/revocation/cases.tsv` is run by `manifest_agreement::cases::rades_agrees_with_dss_on_the_cases_of_revocation`.

## The manifest and the files it lists

| Requirement | Source | Covered by |
| --- | --- | --- |
| A CAdES signature is judged over the bytes of the `ASiCManifest` whose `SigReference` names it, whatever content it carries | P1 §4.4.4.2 | `asic_validate_e_cades::a_signature_over_the_manifest_that_names_it_has_no_finding`, `asic_validate_e_cades::an_altered_manifest_is_a_hash_failure_over_the_content`, `asic_validate_e_cades::the_manifest_is_judged_instead_of_an_attached_content` |
| A time-stamp token is judged the same way, with the same findings | P1 §4.4.4.2 | `asic_validate_e_cades_time_stamps::a_time_stamp_over_the_manifest_that_names_it_has_no_finding_and_gives_what_it_lists`, `asic_validate_e_cades_time_stamps::an_altered_manifest_is_a_hash_failure_over_the_content`, `asic_validate_e_cades_time_stamps::an_altered_missing_or_outside_file_is_a_finding_of_the_time_stamp`, `asic_validate_e_cades_time_stamps::a_manifest_that_does_not_conform_is_a_format_failure_of_the_time_stamp`, `asic_validate_e_cades_time_stamps::the_digest_algorithms_of_the_manifest_are_judged_for_the_time_stamp`, `asic_validate_e_cades_time_stamps::a_file_that_is_not_a_token_has_the_findings_of_its_manifest`, `asic_validate_e_cades_time_stamps::a_signature_and_a_time_stamp_with_their_manifests_are_both_read_in_full` |
| Every digest is checked, and a mismatch or a missing file is a finding of each signer that names it | P1 §4.4.4.2 d | `asic_validate_e_cades::each_file_is_checked_and_named_as_its_manifest_does`, `asic_validate_e_cades::each_signer_has_the_findings_of_the_manifest_and_its_countersignatures_do_not`, `asic_validate_e_cades::a_fault_in_one_manifest_leaves_the_signature_of_the_other_alone` |
| Conformance to the schema, checked by hand; what can be read is still checked | P1 §A.4 | `asic_validate_e_cades_manifests::a_manifest_that_breaks_a_rule_is_a_format_failure_and_the_rest_is_still_checked`, `asic_validate_e_cades_manifests::a_manifest_that_lists_nothing_is_a_format_failure`, `asic_validate_e_cades::a_signature_whose_manifest_is_not_xml_leaves_the_others_alone`, `src/asic/asic_manifest/tests.rs` |
| One `DataObjectReference` for each file | P1 §A.4.2 | `asic_validate_e_cades_manifests::a_file_listed_twice_is_a_format_failure_and_both_digests_are_checked`, `asic_validate_e_cades_manifests::a_missing_or_outside_file_listed_twice_is_a_format_failure` |
| `MimeType`, `Rootfile` and extensions are ignored: nothing to check in an `ASiCManifest`, and `Critical` has no defined effect | P1 §A.4.2 | `asic_validate_e_cades_manifests::a_media_type_a_root_file_and_extensions_give_no_finding` |
| References are relative to the root, percent-encoded or with a leading `/`, and never leave the container | P1 §A.6 | `asic_validate_e_cades::each_file_is_checked_and_named_as_its_manifest_does` |
| Files of `META-INF/`, such as an earlier signature, and `mimetype` are checked as any other | P1 §4.4.2 | `asic_validate_e_cades::an_earlier_signature_and_the_mimetype_are_checked_as_any_file` |
| At least one data object outside `META-INF/`; without it, a deviation and no finding | P1 §4.4.2 | `asic_deviations::an_asic_e_with_no_data_object_is_a_deviation`, `asic_deviations::an_asic_s_has_neither_deviation_of_an_asic_e` |
| A data object that no manifest lists is allowed: a fact in `covered_by`, no finding | P1 §4.1, §4.4.1 | `asic_validate_e_cades::a_data_object_that_no_manifest_lists_is_no_finding` |
| The report gives what each manifest of a file lists and whether each digest matches | (ADR-0008) | `asic_validate_e_cades::the_entry_of_a_file_gives_every_manifest_that_names_it`, `asic_validate_e_cades::a_xades_file_and_those_of_an_asic_s_have_no_manifest` |
| One signature or time-stamp file for each manifest: a manifest that leads to none is a deviation, a signature that none names a format failure | P2 §4.3.1; P1 §4.4.4.2 | `asic_deviations::a_manifest_that_names_no_cades_or_time_stamp_file_is_a_deviation`, `asic_deviations::a_manifest_whose_sig_reference_cannot_be_read_is_a_deviation`, `asic_validate_e_cades::a_signature_that_a_manifest_only_lists_is_not_named_by_it`, `asic_validate_e_cades_time_stamps::a_time_stamp_that_no_manifest_names_still_lacks_one` |
| Several manifests, each signature over its own | P1 §4.1, §4.4.4.2 | `asic_validate_e_cades::a_fault_in_one_manifest_leaves_the_signature_of_the_other_alone` |
| Two manifests for one file are a format failure; each signer or token is judged over the one whose digest it carries | P1 §A.4.2 | `asic_validate_e_cades_ambiguous::a_signature_that_two_manifests_name_is_a_format_failure_of_every_signer`, `asic_validate_e_cades_ambiguous::a_signer_is_judged_over_the_manifest_whose_digest_it_carries`, `asic_validate_e_cades_ambiguous::two_signers_of_one_file_are_each_judged_over_their_own_manifest`, `asic_validate_e_cades_ambiguous::a_signer_whose_digest_matches_no_manifest_is_judged_over_the_first`, `asic_validate_e_cades_ambiguous::a_signer_without_signed_attributes_carries_no_digest_so_it_is_judged_over_the_first`, `asic_validate_e_cades_ambiguous::a_manifest_that_is_not_xml_does_not_make_a_signature_ambiguous`, `asic_validate_e_cades_time_stamps::a_time_stamp_that_two_manifests_name_is_judged_over_the_one_its_imprint_matches` |
| Digest algorithms of the manifest follow TS 119 312; MD5, forbidden only in baseline containers, is unsupported | P1 §5.2.1 | `asic_validate_e_cades::sha1_is_weak_at_the_current_time_and_its_digests_are_still_compared`, `asic_validate_e_cades::a_digest_algorithm_rades_does_not_compute_is_unsupported_and_its_references_not_checked`, `asic_validate_e_cades::each_algorithm_is_reported_once_for_each_manifest`, `asic_validate_e_cades_ambiguous::a_weak_digest_is_a_finding_only_of_the_signers_of_its_manifest` |
| The work and the size of the report are bounded | (hostile input) | `asic_validate_e_cades::a_signer_past_the_limit_of_the_container_says_so_instead_of_looking_clean`, `asic_validate_e_cades::a_sound_container_of_many_files_does_not_reach_the_limit`, `asic_validate_e_cades_time_stamps::a_time_stamp_past_the_limit_of_the_container_says_so`, `asic_validate_e_cades_ambiguous::a_signer_past_the_limit_is_still_ambiguous`, `src/asic/validate/tests.rs` |
| A file that only an `ASiCArchiveManifest` names does not lack a manifest if it is a time stamp | P1 §A.7 | `asic_validate_e_cades_time_stamps::a_time_stamp_that_only_an_archive_manifest_names_does_not_lack_a_manifest`, `asic_validate_e_cades_time_stamps::a_signature_that_only_an_archive_manifest_names_lacks_a_manifest` |
| Judging an `ASiCArchiveManifest`, long-term availability, and archive time stamps over the listed objects | P1 §4.1, §4.4.5, §A.7 | M15 |
| The `.asice` extension | P2 §4.3.1 | None: rades takes the bytes, so the caller sees the name |

## Differences from DSS

`manifest_agreement::rades_agrees_with_dss_on_every_line` holds rades to the verdicts of `tests/asic/manifest-e-cades.tsv`, over containers DSS signs. Its `#rades-verdict` lines give the reason of each difference: a leading `/`, no `DataObjectReference`, two manifests for one signature, no data object outside `META-INF/` and an unknown digest algorithm. DSS also warns of a data object no manifest lists, which rades only reports in `covered_by`. `just dss-asic` judges the containers of DSS's own tests.

## TS 119 164-3 cases

TS 119 164-2 has no case for this form.

| Case | Verdict | Covered by |
| --- | --- | --- |
| `ASiC-E/CS/1` (ZIP) | In | `manifest_agreement::rades_agrees_with_dss_on_every_line` opens DSS's containers; `just dss-asic` those of its tests |
| `ASiC-E/CS/2` (extension) | In | None: rades takes the bytes, so the caller sees the name |
| `ASiC-E/CS/3` (`mimetype`) | In | `asic_deviations::a_missing_mimetype_is_a_deviation`, `asic_deviations::a_foreign_mimetype_is_a_deviation_with_its_value` |
| `ASiC-E/CS/4` (files of `META-INF/`) | In | `asic_deviations::a_manifest_that_names_a_cades_or_time_stamp_file_is_no_deviation`, `asic_validate_e_cades_time_stamps::a_signature_and_a_time_stamp_with_their_manifests_are_both_read_in_full` |
| `ASiC-E/ACAdES/1` (a conformant manifest for each signature) | In | The rows of the manifest above |
| `ASiC-E/ACAdES/2` (the CAdES cases over the manifest) | In | The next table |
| `ASiC-E/ACAdES/3` (evidence records) | Out | Evidence records are not planned |

## The CAdES cases of TS 119 124-3 V1.1.1

| Case | Verdict | Covered by |
| --- | --- | --- |
| `CAdES/BES/1` | In | `cades_acceptance::a_signature_that_claims_no_time_says_so`. ETSI expects it to pass; rades and DSS do not, for it claims no signing time |
| `CAdES/BES/2` | In | `asic_validate_e_cades::a_signature_over_the_manifest_that_names_it_has_no_finding` |
| `CAdES/BES/3` | In | `asic_validate_e_cades_etsi::a_certified_attribute_gives_no_finding` |
| `CAdES/BES/4` | In | `cades_validate_time_stamps::a_correct_time_stamp_says_who_stamped_and_when_and_only_lacks_its_chain`, `manifest_agreement::rades_agrees_with_dss_on_every_line` (`bb-attached-rsa-sha256-content-time-stamp`) |
| `CAdES/BES/5` | In | `cades_validate_countersignatures::the_report_mirrors_the_signer_tree` |
| `CAdES/BES/6` | In | `manifest_agreement::rades_agrees_with_dss_on_every_line` (`bb-attached-rsa-cosign-ecdsa`) |
| `CAdES/BES/7` | In | `asic_validate_e_cades_etsi::every_attribute_of_the_simplest_form_at_once_gives_no_finding` |
| `CAdES/EPES/1` | In | `manifest_agreement::rades_agrees_with_dss_on_every_line` (`bb-detached-rsa-sha256-age`) |
| `CAdES/EPES/2` | In | `asic_validate_e_cades_etsi::a_policy_with_a_user_notice_gives_no_finding` |
| `CAdES/EPES/3` | In | `asic_validate_e_cades_etsi::a_policy_with_a_location_and_a_commitment_gives_no_finding` |
| `CAdES/T/1` | In | `asic_validate_e_cades::a_b_t_signature_is_judged_with_its_time_stamp` |
| `CAdES/T/2` | In | `manifest_agreement::rades_agrees_with_dss_on_every_line` (`bt-cosign-of-bt`) |
| `CAdES/BESN/1` | In | `cades_validate::tampered_content_is_a_hash_failure_and_nothing_else`, `asic_validate_e_cades::an_altered_manifest_is_a_hash_failure_over_the_content` |
| `CAdES/BESN/2` | In | `cades_acceptance::an_expired_certificate_is_out_of_bounds_now` |
| `CAdES/BESN/4` | In | `cades_identification::a_reference_to_another_certificate_leaves_the_signer_unidentified_but_verified` |
| `CAdES/BESN/5` | In | `cades_identification::a_signature_that_binds_no_certificate_is_reported`. The finding has no sub-indication, and DSS passes it as plain CMS |
| `CAdES/TN/1` | In | `asic_validate_e_cades_etsi::a_certificate_expired_at_its_signature_time_stamp_is_out_of_bounds`, with no anchor; `best_signature_time::a_certificate_expired_at_the_best_signature_time_does_not_go_on_whatever_else_does` judges at the time of the time stamp |
| `CAdES/TN/3` | In | `cades_validate_time_stamps::a_time_stamp_over_something_else_is_a_hash_failure_of_the_token_only` |
| `CAdES/TN/4` | In | `cades_validate_time_stamps::an_expired_tsa_certificate_is_out_of_bounds_now_whatever_the_time_it_claims` |
| `CAdES/BESN/3` | In | Cases `crl-signer-revoked` and `crl-signer-on-hold` |
| `CAdES/BESN/6` | In | Case `chain-unknown-root` |
| `CAdES/TN/2` | In | Case `bt-signer-revoked-before` |
| `CAdES/TN/5` | In | Case `bt-tsa-revoked-before`: the time stamp does not pass and is dropped, so the signature is judged at the current time, and passes if it is good then, as in DSS |
| `CAdES/TN/6` | In | Case `bt-tsa-unknown-root`, with the same outcome as `CAdES/TN/5` |
| `CAdES/EPESN/1`, `/2` | Out | The signature policy: M16b |
| The `C`, `X`, `XL`, `A` and `AN` cases | Out | Long-term and legacy forms: M15 and M18 |
