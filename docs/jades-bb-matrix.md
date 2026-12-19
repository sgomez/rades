# JAdES B-B and B-T requirements matrix

The creation side of JAdES B-B and B-T, from TS 119 182-1 V1.2.1 (2024-07) §6.2 Table 1 row by row, with CIR 2026/248 Annex I, as ADR-0001 asks. Each row names the test that covers it, the issue that will, or the reason it is excluded (spec #394). Tests are `file::test` under `tests/`; DSS validates every golden vector of `tests/jades` and builds the same cases to compare them (`oracles/README.md`, `tests/jades/README.md`).

Obligation is that of a generator at the level of the row, as Table 1 states it; "\*" is "should not be incorporated" at that level (§6.2.2 (5)).

## TS 119 182-1 Table 1

| Item | B-B | B-T | Covered by |
| --- | --- | --- | --- |
| `alg` (§5.1.2) | shall | shall | RS256/384/512, PS256/384/512, ES256/384/512: `jades_sign::each_algorithm_writes_its_identifier`; `EdDSA` for Ed25519: `jades_ed25519::eddsa_is_written_in_each_serialization`; all: `dss_jades_bb::each_serialization_and_algorithm_matches_its_golden_vector` |
| `cty` (§5.1.3), not with `sigD` or over a countersigned signature | conditional | conditional | #408 |
| `kid` (§5.1.4), the base64 DER `IssuerSerial` | may | may | #408 |
| `x5u` (§5.1.5) | may | may | Excluded: never written; read raw: `jades_read::the_unprotected_header_and_its_components_come_back_raw`, `jades_raw::http_headers_sig_d_and_x5u_open_raw` |
| `x5c` (§5.1.8), signed; shall be present under CIR 2026/248 Annex I | conditional | conditional | Always, the signer's certificate: `jades_sign::compact_carries_the_protected_header_and_the_payload`; the chain on request in #408 |
| `x5c` unsigned, or in `etsiU` | conditional | conditional | Excluded: TS 119 182-1 §4 allows only `etsiU` in the unprotected header, so only a signed `x5c` meets both the TS and the CIR; read in the unprotected header: `jades_read::an_unsigned_x5c_is_read`, in `etsiU` raw |
| `crit` (§5.1.9), listing `sigD`, and `b64` (RFC 7797 §6) | conditional | conditional | Only when `sigD` or `b64` needs it: `b64` with `crit`: `jades_payload::an_unencoded_attached_payload_is_signed_as_its_bytes`, `jades_payload::an_unencoded_detached_payload_is_signed_but_not_carried`, `dss_jades_payload::each_payload_form_matches_its_golden_vector`; `sigD` with `crit`: `jades_sig_d::object_id_by_uri_signs_the_documents_encoded_one_after_another`, `jades_sig_d::object_id_by_uri_hash_signs_an_empty_payload_and_names_each_hash` |
| Claimed signing time: `iat` (§5.1.11), whole-second NumericDate | shall | shall | `jades_sign::compact_carries_the_protected_header_and_the_payload` |
| Claimed signing time: `sigT` (§5.2.1) | shall not | shall not | Excluded: never created since 2025-07-15; read: `jades_read::sig_t_is_read_when_iat_is_absent` |
| Signed certificate reference: `x5t#S256` (§5.1.7) | conditional | conditional | By default: `jades_sign::compact_carries_the_protected_header_and_the_payload` |
| Signed certificate reference: `x5t#o` (§5.2.2.2) | conditional | conditional | #408, on request instead of `x5t#S256` |
| Signed certificate reference: `sigX5ts` (§5.2.2.3) | conditional | conditional | Excluded from creation: one reference of the signer is what Table 1's cardinality asks; read: `jades_read::certificate_digests_read_in_either_base64_alphabet` |
| `sigD` `ObjectIdByURI` (§5.2.8.3.2) | may | may | `jades_sig_d::object_id_by_uri_signs_the_documents_encoded_one_after_another`, `jades_sig_d::an_unencoded_payload_is_signed_and_hashed_as_the_documents_bytes`, `jades_sig_d::a_sig_d_without_references_is_refused`; read: `jades_sig_d::content_types_are_read_when_present`, `jades_sig_d::a_sig_d_that_is_not_typed_stays_raw`; `dss_jades_sig_d::each_sig_d_case_matches_its_golden_vector`, `dss_jades_sig_d::a_tampered_document_copy_fails_each_kind`; with an attached payload it cannot be asked for, as `Payload::References` carries nothing; DSS's `ctys` is an accepted difference of the comparison |
| `sigD` `ObjectIdByURIHash` (§5.2.8.3.3) | may | may | `jades_sig_d::object_id_by_uri_hash_signs_an_empty_payload_and_names_each_hash`, `jades_sig_d::ed25519_hashes_the_documents_with_sha512`; `hashV` read in either alphabet, strictly: `jades_sig_d::hash_v_is_read_in_either_base64_alphabet`, `jades_sig_d::hash_v_that_is_not_strict_base64_is_not_typed`; `dss_jades_sig_d::each_sig_d_case_matches_its_golden_vector` |
| `sigD` `HttpHeaders` (§5.2.8.2) | may | may | Excluded: neither created nor understood; read raw: `jades_raw::http_headers_sig_d_and_x5u_open_raw`; co-signing and augmentation refused (#409, #411) |
| `srAts` (§5.2.5), claimed and certified | may | may | #406 |
| `srAts` signed assertions | may | may | Excluded: cannot be expressed, only read raw (#406) |
| `srCms` (§5.2.3) | may | may | `jades_commitment::one_commitment_type_is_written_by_its_uri_and_read_back`, `jades_commitment::several_commitment_types_keep_their_order`, `jades_commitment::a_type_with_an_oid_alone_is_written_as_a_urn`, `dss_jades_commitment::each_case_matches_its_golden_vector`; a qualifier is refused: `jades_commitment::a_qualifier_is_refused`; DSS's `desc` is an accepted difference of the comparison |
| `sigPl` (§5.2.4) | may | may | `jades_place::every_field_is_written_in_schema_order_and_read_back`, `jades_place::only_the_fields_given_are_written`, `dss_jades_place::each_case_matches_its_golden_vector`; DSS writes only `addressLocality` and `addressCountry`, the cases use those |
| `sigPId` (§5.2.7), explicit | may | may | By OID, URI and both (`spURI`), hash as `S256`…: `jades_policy::a_policy_by_oid_is_written_as_a_urn_with_its_hash`, `jades_policy::a_policy_by_uri_is_written_as_the_uri`, `jades_policy::a_policy_by_both_is_a_urn_with_the_uri_as_a_qualifier`; read typed and raw: `jades_policy::the_digest_and_the_document_are_read_in_either_alphabet`, `jades_policy::a_policy_that_the_shared_type_cannot_hold_is_raw_only`; DSS: `dss_jades_policy::each_case_matches_its_golden_vector`. Excluded: `SPUserNotice` (`jades_policy::a_user_notice_cannot_be_written`) and a SHA-1 hash, which `digAlg` has no identifier for (`jades_policy::a_sha1_policy_is_refused_for_want_of_an_identifier`) |
| `sigPSt` (§5.3.3), only with a `digVal` in `sigPId` (Table 1 (b)) | conditional | conditional | `jades_policy::the_store_goes_into_etsiu_as_a_base64url_component`, `jades_policy::a_local_uri_store_is_written_as_sigpollocaluri`; refused without the digest: `jades_policy::a_store_without_a_policy_is_refused`, `jades_policy::a_store_whose_policy_has_no_digest_is_refused`, `jades_policy::a_store_of_another_document_is_refused`; DSS: `dss_jades_policy::each_case_matches_its_golden_vector`; `etsiU` is unsigned, so DSS keeps a tampered store valid: `dss_jades_policy::tampered_copies_match_their_golden_vectors` |
| `adoTst` (§5.2.6) | may | may | #407 |
| `cSig` (§5.3.2) | may | may | #410 |
| `sigTst` (§5.3.4), one token each (Table 1 (c), (d)) | \* | shall | #411 |
| `xVals`, `rVals`, `axVals`, `arVals`, `anyValData`, `tstVD` | \* | \* | Excluded: B-LT (M14); read raw: `jades_raw::components_above_b_t_open_raw`, and over DSS's files by `just dss-jades` |
| `xRefs`, `rRefs`, `axRefs`, `arRefs`, `sigRTst`, `rfsTst` (Annex A) | \* | \* | Excluded: shall not from B-LT; read raw over DSS's files by `just dss-jades` |
| `arcTst` | \* | \* | Excluded: B-LTA (M15), with the JSON canonical form for clear `etsiU` it needs; read raw: `jades_raw::components_above_b_t_open_raw`, and over DSS's files by `just dss-jades` |

## Outside the table

| Item | Obligation | Covered by |
| --- | --- | --- |
| `x5t` (§5.1.6) | shall not | Never created: `jades_sign::compact_carries_the_protected_header_and_the_payload`; a defect when read: `jades_defects::x5t_is_a_defect` |
| Every JAdES signed component in the protected header; only `etsiU` unprotected (§4) | shall | `jades_sign::flattened_holds_payload_protected_and_signature`, `jades_sign::general_holds_the_signature_in_an_array` |
| `etsiU` (§5.3.1), base64url | one mode per array | #410, #411: written base64url, appended in the existing mode |
| `etsiU` in clear, or mixed | may | Excluded from creation; read: `jades_read::whitespace_and_crlf_inside_headers_and_components_are_read`, mixed, empty or not an array a defect: `jades_defects::etsi_u_mixed_empty_or_not_an_array_is_a_defect` |
| `b64: false` (RFC 7797), refused where §5 forbids it | may | `jades_payload::an_unencoded_attached_payload_is_signed_as_its_bytes`; refused: `jades_payload::a_period_in_an_unencoded_compact_payload_is_refused`, `jades_payload::bytes_that_are_not_utf8_in_an_unencoded_attached_payload_are_refused` (also in compact, which `Jws::open` could not read back) |
| `typ` | may | Excluded from creation (#383); read raw through `Signature::header_member` |
| Compact, refused when anything needs an unprotected header | (RFC 7515 §7.1) | `jades_policy::a_store_in_a_compact_jws_is_refused` |
| Detached payload without `sigD` (RFC 7515 App. F) | may | `jades_payload::a_detached_payload_is_signed_but_not_carried`, `jades_payload::a_compact_detached_payload_leaves_its_part_empty` |
| Co-signing (O-04), rewritten as general JSON | | #409; a compact co-signature is excluded |
| Dereferencing a `sigD` URI | | Excluded: the caller gives the bytes |
| Reading a signature that breaks the TS, or `crit` where RFC 7515 lets a reader accept it | | Opened, its faults in `Signature::defects`: `jades_defects`; DSS's files read as its tests expect by `just dss-jades` |

## Algorithms

| Item | Covered by |
| --- | --- |
| RS256/384/512, PS256/384/512 (salt = hash length) | `jades_sign::rsa_values_are_written_as_the_key_gives_them`, DSS over `tests/jades/*-rs*` and `*-ps*` |
| ES256/384/512 as fixed-length R‖S, the curve bound to the identifier | `jades_sign::ecdsa_values_are_written_as_r_and_s_of_the_curve_length`, `jades_sign::an_ecdsa_identifier_of_another_curve_is_refused`, DSS over `tests/jades/*-es*` |
| `EdDSA` with Ed25519 (A-07), the 64-byte value as the key gives it | `jades_ed25519::the_value_is_written_as_the_key_gives_it`, `jades_ed25519::a_value_of_another_length_is_refused`, DSS over `tests/jades/*-ed25519*` with `EdDSA` enabled in its policy |
| Ed448, and the `Ed25519` identifier when writing | Excluded (#388); DSS knows neither |
| Brainpool, SHA-3, `ES256K`, ML-DSA | Excluded: no JWA identifier in TS 119 312 (#383); SHA-3 refused in `jades_sign::an_algorithm_without_identifier_is_refused` |
| `HS*`, `none` | Excluded: not signatures |

## Out of scope

| Item | Reason |
| --- | --- |
| Deciding whether a JWS is valid | M13 |
| ASiC with JAdES | No ETSI text defines it, DSS has none and the CIR requires none (#384) |
| QWAC 2 TLS certificate binding (TS 119 411-5) | Not a Table 1 row (#388) |
| Interoperability with AutoFirma (C-14) | AutoFirma has no JAdES |
| A JSON API | The engine stays private (ADR-0007) |

## Conformance checker

The ETSI conformance checker over attached JWS of every kind, compact, flattened and general: #412.
