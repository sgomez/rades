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
| `mimetype` first, stored, no extra field, `application/vnd.etsi.asic-s+zip` or `application/vnd.etsi.asic-e+zip` | may; written always (#358) | `asic_s_cades::mimetype_is_first_and_stored_and_the_rest_deflated_with_sizes_up_front`; ASiC-E: #365 |
| `mimetype` with the data object's media type | may | Excluded: P1 §4.3.3.1 contradicts itself and its examples use the ETSI type (#353) |
| Archive comment `mimetype=<type>` | may | Excluded: rades writes no comment; a foreign one is copied byte for byte (#366, #367) |
| Every entry rades did not write copied byte for byte, local header and compressed data | (ADR-0006) | #366, #367; judged by the corpus recipe, not by DSS (#361) |

## ASiC-S (P1 §4.3, Tables 3 and 4)

| Item | Obligation | Covered by |
| --- | --- | --- |
| One data object at the root, the only root entry besides `mimetype` | shall | `asic_s_cades::a_data_object_in_a_subfolder_is_refused_in_an_asic_s`, `asic_s_cades::an_asic_s_without_one_data_object_is_refused`, `asic_s_xades::an_asic_s_without_one_data_object_is_refused`, `asic_s_xades::the_data_objects_named_must_be_the_one_of_the_container` |
| A data object name: not empty, no leading `/`, no `..` or empty segment, not under `META-INF/`, not `mimetype` | (spec #358, P1 §A.6) | `asic_s_cades::a_name_that_escapes_or_shadows_an_entry_is_refused`, `asic_s_cades::a_plain_name_is_taken` |
| `META-INF/signature.p7s`: one CAdES `SignedData`, detached over the data object, its MIME type in `mime-type` | shall | `asic_s_cades::the_container_opens_again_with_its_detached_cades`, `asic_s_cades::another_mime_type_in_the_options_is_refused_before_any_data_to_sign`, `asic_s_cades::an_asic_e_takes_no_cades` |
| `META-INF/signatures.xml`: `asic:XAdESSignatures` with detached `ds:Signature`, each referencing the data object explicitly, exclusive C14N | shall | `asic_s_xades::the_signature_file_holds_one_detached_signature_under_the_asic_root`, `asic_s_xades::a_reference_is_percent_encoded_and_still_names_its_data_object`, `dss_asic_s_xades::a_difficult_name_matches_its_golden_vector` |
| Another canonicalization or an `insertion_point` in `xades::Options` refused | (spec #358) | `asic_s_xades::another_canonicalization_is_refused_before_any_data_to_sign`, `asic_s_xades::an_insertion_point_is_refused_before_any_data_to_sign` |
| A XAdES content time stamp through `asic::PendingSignature`; a CAdES one in `cades::Options` | (spec #358) | `asic_s_xades::a_content_time_stamp_is_added_through_the_pending_signature`, `asic_s_xades::a_cades_pending_signature_takes_its_content_time_stamp_in_the_options` |
| No other file in `META-INF` | shall not | `asic_s_cades::mimetype_is_first_and_stored_and_the_rest_deflated_with_sizes_up_front`, `asic_s_xades::the_signature_file_holds_one_detached_signature_under_the_asic_root`; a foreign one is copied when co-signing (#366) |
| Co-signatures inside the one signature file | shall | #366 |
| `.asics` extension | shall | The caller names the file; the module docs say `.asics` |

## ASiC-E with XAdES (P1 §4.4.3, Table 5)

| Item | Obligation | Covered by |
| --- | --- | --- |
| At least one data object outside `META-INF`, names with spaces, `%`, non-ASCII characters and subfolders | shall | #365 |
| `META-INF/*signatures*.xml`, each with `asic:XAdESSignatures` and its signatures; rades names them `signatures<n>.xml` | shall | #365, #367 |
| Each signature references its data objects explicitly in `SignedInfo`, percent-encoded (RFC 3986), with their `DataObjectFormat` | shall | #365 |
| `META-INF/manifest.xml`, ODF 1.2: `/` with the ASiC-E media type, each data object with its MIME type, in the caller's order | shall | #365 |
| `manifest.xml` never signed | (spec #358) | #365 |
| Adding data objects, refused when a signature covers `manifest.xml` | (spec #358) | #367 |
| A new signature file, refused when its `Id`s collide with another's | (spec #358) | #367 |
| `.asice` extension | shall | The caller names the file; the module docs say `.asice` (#365) |

## Augmentation to B-T (O-11)

| Item | Obligation | Covered by |
| --- | --- | --- |
| A signature time stamp on the signature the caller names, rewriting only its signature file | shall at B-T | #364 |
| B-T creation as B-B followed by augmentation | (spec #358) | #364 |

## Exclusions of #358

| Item | Reason |
| --- | --- |
| ASiC-E with CAdES, and containers holding only a time stamp (F-43, F-44, F-45) | P2 gives them no baseline level and rFirma uses neither: M5b. Their signature files are recognized when opening, not created |
| B-LT, B-LTA and `ASiCArchiveManifest` | M14, M15 |
| Deciding whether a signature is valid, and the negative cases of TS 119 164-2 | M13; tampered copies of rades' containers are in the tests |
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
| `ASiC-S/CBB`, `CAdES/BB/4` | In | #366: several signers are a co-signature |
| `ASiC-S/CBB`, `CAdES/BB/5` | Out | A countersignature stays inside `signature.p7s`, and the container has no verb that adds one (spec #358, Out of Scope) |
| `ASiC-S/CBB`, `CAdES/BB/2`, `/9` | Out | Excluded as in CAdES: a certified attribute; SHA-1 and `signing-certificate` v1 |
| `ASiC-S/CBT`, `CAdES/BT/1`–`/3` | In | #364 |
| `ASiC-S/XBB`, the one-object `XAdES/BB` cases `/1`, `/3`, `/5`, `/7`, `/11`, `/14`, `/15` | In | `dss_asic_s_xades::every_algorithm_matches_its_golden_vector` (`/1`), `dss_asic_s_xades::every_property_matches_its_golden_vector` (`/3` a commitment type, `/5` a production place, `/7` a claimed role, `/14` a policy, `/15` its qualifiers passing through `xades::Options` untouched as the rest), `dss_asic_s_xades::a_content_time_stamp_matches_its_golden_vector` (`/11`); DSS validates and builds the same (`tests/asic/manifest.tsv`, `tests/asic/cases.tsv`), and fails `dss_asic_s_xades::tampered_copies_match_their_golden_vectors` |
| `ASiC-S/XBB`, `XAdES/BB/10` | Out | A countersignature stays inside `signatures.xml`, and the container has no verb that adds one (spec #358, Out of Scope) |
| `ASiC-S/XBB`, `XAdES/BB/16`, `/17` | Out | A `SignaturePolicyStore` is added to a finished signature, and the container has no verb that rewrites a signature file but the B-T time stamp (#364) |
| `ASiC-S/XBB`, `XAdES/BB/6`, `/8`, `/9` | Out | Excluded as in XAdES: attribute certificates and signed assertions |
| `ASiC-S/XBT`, `XAdES/BT/1`, `/3` | In | #364 |
| `ASiC-E/BCS/1`–`/5` | In | #365 |
| `ASiC-E/BSC/X1`–`/X4`, with one and with several signature files | In | #365, #367 |
| `ASiC-E/XBB`, every `XAdES/BB` case but `/6`, `/8`, `/9`, over one file and over two; `/13` with a claimed role | In | #365 |
| `ASiC-E/XBB`, `XAdES/BB/6`, `/8`, `/9` | Out | Excluded as in XAdES |
| `ASiC-E/XBT`, every `XAdES/BT` case; `/4` with a claimed role | In | #364, #365 |
| `*/CBLT`, `*/CBLTA`, `*/XBLT`, `*/XBLTA`, and the §7 augmentation from B-T to B-LTA | Out | M14, M15 |
| `*/CBBN`, `*/CBTN`, `*/XBBN`, `*/XBTN` | Out of creation | M13; tampered copies of rades' containers in the tests |
| TS 119 164-3, the additional containers | Out | M5b |

No ETSI case augments to B-T, so O-11 is covered by rades' own cases (#364).
