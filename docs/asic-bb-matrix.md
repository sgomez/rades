# ASiC B-B and B-T requirements matrix

The creation side of the three ASiC baseline containers, ASiC-S with CAdES, ASiC-S with XAdES and ASiC-E with XAdES, at B-B and B-T, from EN 319 162-1 V1.1.1 (P1) and EN 319 162-2 V1.1.1 (P2), as ADR-0001 asks; the research is in `docs/research/asic-standards.md` on the branch `research/asic-standards` (#349). Each row names the test that covers it, the issue that will, or the reason it is excluded. Tests are `file::test` under `tests/`; DSS validates every container of `tests/asic` and builds the same cases to compare them (`oracles/README.md`). The inner signatures follow [`cades-bb-matrix.md`](cades-bb-matrix.md) and [`xades-bb-matrix.md`](xades-bb-matrix.md).

Obligation is that of a generator at the level of the row.

## The ZIP (P1 §4.2, §A.1)

| Item | Obligation | Covered by |
| --- | --- | --- |
| A ZIP per APPNOTE 6.3.3 and ISO/IEC 21320-1, one volume, no encryption | shall | `asic_s_cades::mimetype_is_first_and_stored_and_the_rest_deflated_with_sizes_up_front`, `asic_s_cades::the_container_opens_again_with_its_detached_cades`; DSS validates every container of `tests/asic` |
| Stored or deflate only; data objects deflated with their sizes in the local header, no data descriptors, no comments | shall | `asic_s_cades::mimetype_is_first_and_stored_and_the_rest_deflated_with_sizes_up_front` |
| Names in UTF-8, with the UTF-8 flag | shall | `asic_s_cades::mimetype_is_first_and_stored_and_the_rest_deflated_with_sizes_up_front` |
| ZIP64 only when the archive needs it | (spec #358) | `asic_s_cades::mimetype_is_first_and_stored_and_the_rest_deflated_with_sizes_up_front` checks that an ordinary container has none; a container past 4 GiB, the only one that needs it, is too large to test |
| The same inputs give the same bytes | (spec #358) | `asic_s_cades::the_same_inputs_give_the_same_bytes`, `dss_asic_s_cades::every_algorithm_matches_its_golden_vector` |
| `mimetype` first, stored, no extra field, `application/vnd.etsi.asic-s+zip` or `application/vnd.etsi.asic-e+zip` | may; written always (#358) | `asic_s_cades::mimetype_is_first_and_stored_and_the_rest_deflated_with_sizes_up_front`; ASiC-E: `asic_e_xades::the_manifest_lists_every_data_object_in_the_callers_order_unsigned` |
| `mimetype` with the data object's media type | may | Excluded: P1 §4.3.3.1 contradicts itself and its examples use the ETSI type (#353) |
| Archive comment `mimetype=<type>` | may | Excluded: rades writes no comment; a foreign one is copied byte for byte, `asic_time_stamp::a_rewrite_changes_only_the_stamped_file_and_mimetype` |
| Every entry rades did not write copied byte for byte, local header and compressed data, names without the UTF-8 flag as their bytes | (ADR-0006) | `asic_time_stamp::a_rewrite_changes_only_the_stamped_file_and_mimetype`, `asic_time_stamp::a_zip64_entry_is_copied_with_its_offset_moved_in_its_extra_field`; judged over DSS's files by the corpus recipe (`just dss-asic`), not by DSS |

## ASiC-S (P1 §4.3, Tables 3 and 4)

| Item | Obligation | Covered by |
| --- | --- | --- |
| One data object at the root, the only root entry besides `mimetype` | shall | `asic_s_cades::a_data_object_in_a_subfolder_is_refused_in_an_asic_s`, `asic_s_cades::an_asic_s_without_one_data_object_is_refused`, `asic_s_xades::an_asic_s_without_one_data_object_is_refused`, `asic_s_xades::the_data_objects_named_must_be_the_one_of_the_container`; `asic_e_add::an_asic_s_takes_no_data_object` |
| A data object name: not empty, no leading `/`, no `..` or empty segment, not under `META-INF/`, not `mimetype` | (spec #358, P1 §A.6) | `asic_s_cades::a_name_that_escapes_or_shadows_an_entry_is_refused`, `asic_s_cades::a_plain_name_is_taken` |
| `META-INF/signature.p7s`: one CAdES `SignedData`, detached over the data object, its MIME type in `mime-type` | shall | `asic_s_cades::the_container_opens_again_with_its_detached_cades`, `asic_s_cades::another_mime_type_in_the_options_is_refused_before_any_data_to_sign`, `asic_s_cades::an_asic_e_takes_no_cades` |
| `META-INF/signatures.xml`: `asic:XAdESSignatures` with detached `ds:Signature`, each referencing the data object explicitly, exclusive C14N | shall | `asic_s_xades::the_signature_file_holds_one_detached_signature_under_the_asic_root`, `asic_s_xades::a_reference_is_percent_encoded_and_still_names_its_data_object`, `dss_asic_s_xades::a_difficult_name_matches_its_golden_vector` |
| Another canonicalization or an `insertion_point` in `xades::Options` refused | (spec #358) | `asic_s_xades::another_canonicalization_is_refused_before_any_data_to_sign`, `asic_s_xades::an_insertion_point_is_refused_before_any_data_to_sign` |
| A XAdES content time stamp through `asic::PendingSignature`; a CAdES one in `cades::Options` | (spec #358) | `asic_s_xades::a_content_time_stamp_is_added_through_the_pending_signature`, `asic_s_xades::a_cades_pending_signature_takes_its_content_time_stamp_in_the_options` |
| No other file in `META-INF` | shall not | `asic_s_cades::mimetype_is_first_and_stored_and_the_rest_deflated_with_sizes_up_front`, `asic_s_xades::the_signature_file_holds_one_detached_signature_under_the_asic_root`; a foreign one is copied when stamping, `asic_time_stamp::a_rewrite_changes_only_the_stamped_file_and_mimetype`, and when co-signing, `asic_s_co_sign::a_foreign_asic_s_keeps_its_extra_meta_inf_files_and_comment_byte_for_byte` |
| Co-signatures inside the one signature file, which the caller names; `complete` returns the new signature's target | shall | `asic_s_co_sign::a_cades_co_signature_adds_a_signer_to_the_one_signature_file`, `asic_s_co_sign::a_xades_co_signature_goes_detached_under_the_asic_root_of_the_one_signature_file`, `asic_s_co_sign::the_signature_file_has_to_be_there_and_of_the_format`, `asic_s_co_sign::a_cades_co_signature_keeps_the_mime_type_of_the_earlier_signer`, `asic_s_co_sign::the_xades_options_keep_exclusive_c14n_and_no_insertion_point`, `asic_s_co_sign::an_asic_e_has_no_co_sign_verb`; over rades', DSS's and AutoFirma's containers, `dss_asic_s_co_sign`, which DSS validates and, but for AutoFirma's and a CAdES co-signature by the same certificate (`oracles/README.md`), builds the same |
| A signature in an ASiC-S that holds a time stamp refused | (spec #358) | `asic_s_co_sign::an_asic_s_that_holds_a_time_stamp_takes_no_signature` |
| `.asics` extension | shall | The caller names the file; the module docs say `.asics` |

## ASiC-E with XAdES (P1 §4.4.3, Table 5)

| Item | Obligation | Covered by |
| --- | --- | --- |
| At least one data object outside `META-INF`, names with spaces, `%`, non-ASCII characters and subfolders | shall | `asic_e_xades::an_asic_e_with_no_data_objects_is_refused`, `asic_e_xades::a_name_that_escapes_or_shadows_an_entry_is_refused`, `asic_e_xades::a_repeated_name_is_refused_ignoring_case`, `asic_e_xades::difficult_names_and_subfolders_are_taken`, `dss_asic_e_xades::one_and_two_data_objects_match_their_golden_vectors` (`e-xades-two`) |
| `META-INF/*signatures*.xml`, each with `asic:XAdESSignatures` and its signatures; rades names them `signatures<n>.xml` | shall | `asic_e_xades::one_named_data_object_is_signed_alone`, `asic_e_xades::a_new_signature_goes_into_the_first_signature_file_free`; `asic_e_add::the_new_signature_goes_in_the_first_free_file_and_leaves_the_others_alone`; over DSS's containers, `dss_asic_e_co_sign::dss_containers_get_a_second_signature` |
| Each signature references its data objects explicitly in `SignedInfo`, percent-encoded (RFC 3986), with their `DataObjectFormat` | shall | `asic_e_xades::several_named_data_objects_each_have_their_reference_and_format`, `asic_e_xades::naming_no_unknown_or_repeated_data_object_is_refused`, `asic_e_xades::another_canonicalization_or_an_insertion_point_is_refused`, `asic_e_xades::an_asic_e_takes_no_cades` |
| `META-INF/manifest.xml`, ODF 1.2: `/` with the ASiC-E media type, each data object with its MIME type, in the caller's order | shall | `asic_e_xades::the_manifest_lists_every_data_object_in_the_callers_order_unsigned`; DSS builds the same manifest (`tests/asic/cases.tsv`) |
| `manifest.xml` never signed | (spec #358) | `asic_e_xades::the_manifest_lists_every_data_object_in_the_callers_order_unsigned` |
| Adding data objects, refused when a signature or time stamp covers `manifest.xml` | (spec #358) | `asic_covered_files::data_objects_are_refused_when_an_archive_manifest_lists_manifest_xml`, `asic_e_add::data_objects_are_refused_when_a_signature_covers_manifest_xml`, `asic_e_add::data_objects_join_the_container_in_the_callers_order` |
| A new signature file, refused when its `Id`s collide with another's | (spec #358) | `asic_e_add::a_signature_file_with_ids_of_another_is_refused` |
| `.asice` extension | shall | The caller names the file; the module docs say `.asice` |

## Augmentation to B-T (O-11)

| Item | Obligation | Covered by |
| --- | --- | --- |
| A signature time stamp on the signature the caller names, rewriting only its signature file; a CAdES target is the signer's signature value, which later co-signatures and time stamps do not move | shall at B-T | `asic_time_stamp::a_cades_signature_reaches_b_t_inside_its_file`, `asic_s_co_sign::each_cades_target_stamps_its_own_signer_after_a_co_signature`, `asic_time_stamp::a_xades_signature_named_by_its_id_reaches_b_t`, `asic_time_stamp::a_rewrite_changes_only_the_stamped_file_and_mimetype` |
| Changing a signature file or `mimetype` that a XAdES reference, `ASiCManifest` or `ASiCArchiveManifest` covers refused, also when signing | P1 §4.4.2, §A.7 | `asic_covered_files::a_signature_file_that_a_signed_manifest_lists_is_not_stamped`, `asic_covered_files::a_listed_mimetype_is_refused_only_if_its_content_would_change`, `asic_covered_files::a_signature_file_that_an_archive_manifest_lists_is_not_co_signed` |
| The nonce from an injected generator; the request through the RFC 3161 client of CAdES and XAdES | (spec #358) | `asic_time_stamp::the_cades_request_covers_the_signature_value`, `asic_time_stamp::the_xades_request_covers_the_signature_value_with_exclusive_c14n` |
| A file or a target that is not a signature of the container refused | (spec #358) | `asic_time_stamp::a_file_that_is_not_a_signature_file_of_the_container_is_refused`, `asic_time_stamp::a_target_of_the_other_format_is_refused`, `asic_time_stamp::a_time_stamp_file_takes_no_signature_time_stamp`, `asic_time_stamp::an_unknown_xades_id_is_refused`, `asic_time_stamp::an_unknown_cades_signature_value_is_refused`, `asic_time_stamp::a_token_over_another_signature_is_refused` |
| B-T creation as B-B followed by augmentation | (spec #358) | `dss_asic_s_bt::rades_b_b_containers_reach_b_t` (`s-cades-bt`, which DSS builds in one step) |
| B-T over containers of DSS and AutoFirma | (spec #358) | `dss_asic_s_bt::dss_b_b_containers_reach_b_t`, `dss_asic_s_bt::autofirma_b_b_containers_reach_b_t`; DSS fails AutoFirma's XAdES B-B already, and its B-T alike (`tests/asic/README.md`) |

## Exclusions of #358

| Item | Reason |
| --- | --- |
| ASiC-E with CAdES, and containers holding only a time stamp (F-43, F-44, F-45) | P2 gives them no baseline level and rFirma uses neither: M5b; validating ASiC-E with CAdES is in [its matrix](asic-e-cades-validation-matrix.md). Their signature files are recognized when opening, not created |
| B-LT, B-LTA and `ASiCArchiveManifest` | M14, M15 |
| Deciding whether a signature is valid, and the negative cases of TS 119 164-2 | ASiC-S with CAdES: `asic::Container::validate` (`asic_validate`, `manifest_agreement`); ASiC-S and ASiC-E with XAdES: the same method (`asic_validate_xades`, `manifest_agreement`); ASiC-E with CAdES: [its matrix](asic-e-cades-validation-matrix.md). An ASiC-S with no signature file is a deviation (`asic_deviations::an_asic_s_with_no_signature_file_is_a_deviation`) |
| Evidence records (`evidencerecord.*`, `ASiCEvidenceRecordManifest`) | A preservation service's concern |
| ASiC with JAdES | JAdES does not exist yet (M6) |
| OpenDocument | Signed with XAdES in a ZIP, but its own standard; `open` refuses it by name (#360) |
| Packaging several files into one ASiC-S | The caller zips them; a ZIP data object is signed as bytes |
| Merging two containers, and DSS's checks beyond repeated identifiers | Out of scope (#353) |
| A ZIP API | rades is not a ZIP library (ADR-0006) |
| Signing `manifest.xml` | It blocks adding data objects, and baseline does not ask for it |
| A co-sign verb in ASiC-E | A new signature goes in a new signature file |
| A helper that stamps every signature | The caller loops over the signature files |
| Countersignatures with an ASiC mechanism of their own | They stay inside the CAdES or XAdES signature file |
| Creating the older forms: `.zip`, `.scs`, `.sce`, other roots, implied references, extra files in an ASiC-S `META-INF` | Read, not created: not baseline (#351) |
| The data object's type in `mimetype`, data descriptors or comments | Not baseline, or not reproducible |
| Mixing CAdES and XAdES in one container | Neither P1 nor TS 119 164-3 defines it |
| Matching AutoFirma's output: its deflated `mimetype`, unchecked names, sniffed default names | It breaks P1 §A.1 and §A.6; rades reads it (#361) |
| The excluded inner cases `CAdES/BB/2`, `/9`, `XAdES/BB/6`, `/8`, `/9` | Excluded here as in the CAdES and XAdES matrices |

## TS 119 164-2 cases

| Cases | Verdict | Covered by |
| --- | --- | --- |
| `ASiC-S/BCS/1`–`/5` | In | `asic_s_cades::mimetype_is_first_and_stored_and_the_rest_deflated_with_sizes_up_front`, `asic_s_cades::a_name_that_escapes_or_shadows_an_entry_is_refused`, `asic_s_cades::the_container_opens_again_with_its_detached_cades`, `asic_s_xades::the_signature_file_holds_one_detached_signature_under_the_asic_root` |
| `ASiC-S/CBB`, `CAdES/BB/1`, `/3`, `/6`–`/8` | In | `dss_asic_s_cades::every_algorithm_matches_its_golden_vector` (`/1`), `dss_asic_s_cades::every_property_matches_its_golden_vector` (`/3` a claimed role, `/6` a commitment type, the signer location passing through `cades::Options` untouched as the rest, `/7` a content time stamp, `/8` a policy); DSS validates and builds the same (`tests/asic/manifest.tsv`, `tests/asic/cases.tsv`), and fails `dss_asic_s_cades::tampered_copies_match_their_golden_vectors` |
| `ASiC-S/CBB`, `CAdES/BB/4` | In | `dss_asic_s_co_sign` (`s-cades-cosign`, `foreign-s-cades-cosign`, `autofirma-s-cades-cosign`, `s-cades-cosign-same-signer`): several signers are a co-signature; DSS validates and builds the same (`tests/asic/manifest.tsv`, `tests/asic/cases.tsv`) |
| `ASiC-S/CBB`, `CAdES/BB/5` | Out | A countersignature stays inside `signature.p7s`, and the container has no verb that adds one (spec #358, Out of Scope) |
| `ASiC-S/CBB`, `CAdES/BB/2`, `/9` | Out | Excluded as in CAdES: a certified attribute; SHA-1 and `signing-certificate` v1 |
| `ASiC-S/CBT`, `CAdES/BT/1`–`/3` | In | `dss_asic_s_bt::rades_b_b_containers_reach_b_t` (`s-cades-bt`, `s-cades-ecdsa-bt`), `dss_asic_s_bt::dss_b_b_containers_reach_b_t`; DSS validates and builds the same (`tests/asic/manifest.tsv`, `tests/asic/cases.tsv`) |
| `ASiC-S/XBB`, the one-object `XAdES/BB` cases `/1`, `/3`, `/5`, `/7`, `/11`, `/14`, `/15` | In | `dss_asic_s_xades::every_algorithm_matches_its_golden_vector` (`/1`), `dss_asic_s_xades::every_property_matches_its_golden_vector` (`/3` a commitment type, `/5` a production place, `/7` a claimed role, `/14` a policy, `/15` its qualifiers passing through `xades::Options` untouched as the rest), `dss_asic_s_xades::a_content_time_stamp_matches_its_golden_vector` (`/11`); DSS validates and builds the same (`tests/asic/manifest.tsv`, `tests/asic/cases.tsv`), and fails `dss_asic_s_xades::tampered_copies_match_their_golden_vectors` |
| `ASiC-S/XBB`, `XAdES/BB/10` | Out | A countersignature stays inside `signatures.xml`, and the container has no verb that adds one (spec #358, Out of Scope) |
| `ASiC-S/XBB`, `XAdES/BB/16`, `/17` | Out | A `SignaturePolicyStore` is added to a finished signature, and the container has no verb that rewrites a signature file but the B-T time stamp |
| `ASiC-S/XBB`, `XAdES/BB/6`, `/8`, `/9` | Out | Excluded as in XAdES: attribute certificates and signed assertions |
| `ASiC-S/XBT`, `XAdES/BT/1`, `/3` | In | `dss_asic_s_bt::rades_b_b_containers_reach_b_t` (`s-xades-bt`, `s-xades-ecdsa-bt`), `dss_asic_s_bt::dss_b_b_containers_reach_b_t`; DSS validates and extends rades' B-B with the same tokens (`tests/asic/manifest.tsv`, `tests/asic/cases.tsv`) |
| `ASiC-E/BCS/1`–`/5` | In | `asic_e_xades::the_manifest_lists_every_data_object_in_the_callers_order_unsigned`, `asic_e_xades::a_name_that_escapes_or_shadows_an_entry_is_refused`, `asic_e_xades::difficult_names_and_subfolders_are_taken` |
| `ASiC-E/BSC/X1`–`/X4`, with one and with several signature files | In | One file: `dss_asic_e_xades::one_and_two_data_objects_match_their_golden_vectors`, DSS validates and builds the same manifest, references and media types; several: `asic_e_xades::a_new_signature_goes_into_the_first_signature_file_free`, and over DSS's containers, `dss_asic_e_co_sign::dss_containers_get_a_second_signature`, which DSS validates |
| `ASiC-E/XBB`, `XAdES/BB/1`, `/2`, `/3`, `/5`, `/7`, `/11`, `/14`, `/15`, over one file and over two; `/13` with a claimed role | In | `dss_asic_e_xades::one_and_two_data_objects_match_their_golden_vectors` (`/1` over one, `/2` over two), `dss_asic_e_xades::every_algorithm_matches_its_golden_vector`, `dss_asic_e_xades::every_property_matches_its_golden_vector` (`/3` a commitment type, `/5` a production place, `/7` a claimed role, `/14` a policy, `/15` its qualifiers passing through `xades::Options` untouched as the rest), `dss_asic_e_xades::a_content_time_stamp_matches_its_golden_vector` (`/11`), `dss_asic_e_xades::every_property_at_once_matches_its_golden_vector` (`/13` with a claimed role, no individual time stamp); DSS validates and builds the same (`tests/asic/manifest.tsv`, `tests/asic/cases.tsv`), and fails `dss_asic_e_xades::tampered_copies_match_their_golden_vectors` |
| `ASiC-E/XBB`, `XAdES/BB/4` | In | `asic_e_xades::a_commitment_for_some_objects_passes_through_the_options`: `xades::Options` reaches the signature untouched, and the XAdES matrix covers the rest |
| `ASiC-E/XBB`, `XAdES/BB/10`, `/16`, `/17` | Out | As in ASiC-S: a countersignature stays inside its signature file, and a `SignaturePolicyStore` is added to a finished signature; the container has no verb for either |
| `ASiC-E/XBB`, `XAdES/BB/12` | Out | `asic::PendingSignature` gives content time stamps over every data object only, not individual ones |
| `ASiC-E/XBB`, `XAdES/BB/6`, `/8`, `/9` | Out | Excluded as in XAdES |
| `ASiC-E/XBT`, `XAdES/BT/1`, `/3`; `/4` with a claimed role | In | `dss_asic_e_xades::b_b_containers_reach_b_t` (`/1` `e-xades-bt`; `/4` `e-xades-all-bt`, with a claimed role and no individual time stamp), `asic_e_xades::a_signature_file_of_an_asic_e_reaches_b_t_by_augmentation`; DSS validates and extends rades' B-B with the same tokens. `/3`, a second time stamp, is a second call to the same `xades::Document` step, `xades_bt::a_second_time_stamp_goes_after_the_first` |
| `ASiC-E/XBT`, `XAdES/BT/2` | Out | An individual time stamp, out as `XAdES/BB/12` |
| `*/CBLT`, `*/CBLTA`, `*/XBLT`, `*/XBLTA`, and the §7 augmentation from B-T to B-LTA | Out | M14, M15 |
| `*/CBBN`, `*/CBTN`, `*/XBBN`, `*/XBTN` | Out of creation | `asic::Container::validate`: `asic_validate` (CAdES); `asic_validate_xades` (an altered or removed data object, no `manifest.xml`, an unreadable signature file); the `*-tampered-*` containers, as DSS judges them (`manifest_agreement`) |
| TS 119 164-3, the additional containers | Out | [Validating ASiC-E with CAdES](asic-e-cades-validation-matrix.md); M5b for the rest |

No ETSI case augments to B-T, so O-11 is covered by rades' own cases: `asic_time_stamp`, `dss_asic_s_bt` and `dss_asic_e_xades::b_b_containers_reach_b_t`.
