//! The `signature-policy-store` attribute of CAdES (EN 319 122-1, section 5.2.10), added to finished signatures.

use crate::common;

use common::cms::{
    assert_der, attribute, children, content_info, elements, signed_data, signer_infos, tlv,
    with_signer_infos, with_unsigned,
};
use der::asn1::ObjectIdentifier;
use rades::cades::{self, Content, Defect, Options, SignerPath};
use rades::{
    DigestAlgorithm, DocSpecification, Error, ExplicitPolicy, PolicyDocument, PolicyHashAlgorithm,
    SignatureAlgorithm, SignaturePolicyStore, SigningTime,
};
use sha2::Digest;

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const SIGNING_TIME: u64 = 1_792_584_000;
const POLICY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4.5.6");
const LOCAL_URI: &str = "file:///policies/rades.txt";
const ID_DATA_TLV: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
/// `id-aa-ets-sigPolicyStore`, 0.4.0.19122.1.3.
const STORE_TLV: &[u8] = b"\x06\x07\x04\x00\x81\x95\x32\x01\x03";
const COUNTERSIGNATURE_TLV: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06";

fn policy_document() -> Vec<u8> {
    common::read("cades/policy.txt")
}

fn specification() -> DocSpecification {
    DocSpecification::Oid(ObjectIdentifier::new_unwrap("1.2.3"))
}

fn store(document: &[u8]) -> SignaturePolicyStore {
    SignaturePolicyStore::new(specification(), PolicyDocument::Encoded(document.to_vec()))
}

fn local_store() -> SignaturePolicyStore {
    SignaturePolicyStore::new(
        DocSpecification::Uri("urn:x".to_owned()),
        PolicyDocument::LocalUri(LOCAL_URI.to_owned()),
    )
}

fn policy(hash: Vec<u8>) -> ExplicitPolicy {
    ExplicitPolicy::new(
        POLICY_OID,
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        hash,
    )
}

fn policy_over(document: &[u8]) -> ExplicitPolicy {
    policy(sha2::Sha256::digest(document).to_vec())
}

fn sign(content: Content<'_>, policy: Option<ExplicitPolicy>) -> Vec<u8> {
    let options = policy.map_or_else(Options::default, |p| Options::default().signature_policy(p));
    let pending = cades::sign(
        content,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &options,
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn signed_over(document: &[u8]) -> Vec<u8> {
    sign(
        Content::Detached(&common::read("cades/content.txt")),
        Some(policy_over(document)),
    )
}

fn signature() -> Vec<u8> {
    signed_over(&policy_document())
}

fn add(signature: &[u8], store: &SignaturePolicyStore) -> Result<Vec<u8>, Error> {
    cades::add_signature_policy_store(signature, &SignerPath::signer(0), store)
}

#[test]
fn the_document_is_added_as_in_en_319_122_1() {
    let before = signature();
    let after = add(&before, &store(&policy_document())).unwrap();
    let value = tlv(
        0x30,
        &[b"\x06\x02\x2a\x03", &tlv(0x04, &policy_document())[..]].concat(),
    );
    let info = with_unsigned(&signer_infos(&before)[0], &attribute(STORE_TLV, &value));
    assert_eq!(after, with_signer_infos(&before, &[info]));
    assert_der(&after);
}

#[test]
fn a_local_uri_is_added_as_in_en_319_122_1() {
    let before = signature();
    let after = add(&before, &local_store()).unwrap();
    let value = tlv(
        0x30,
        &[tlv(0x16, b"urn:x"), tlv(0x16, LOCAL_URI.as_bytes())].concat(),
    );
    let info = with_unsigned(&signer_infos(&before)[0], &attribute(STORE_TLV, &value));
    assert_eq!(after, with_signer_infos(&before, &[info]));
}

#[test]
fn decoding_returns_the_store_and_its_specification() {
    assert_eq!(
        cades::decode(&signature()).unwrap().signers()[0].signature_policy_store(),
        None
    );
    for store in [store(&policy_document()), local_store()] {
        let signature = add(&signature(), &store).unwrap();
        for signature in [
            common::indefinite(&signature, &common::certificates()),
            signature,
        ] {
            let decoded = cades::decode(&signature).unwrap();
            let found = decoded.signers()[0].signature_policy_store().unwrap();
            assert_eq!(found.specification(), store.specification());
            assert_eq!(found.document(), store.document());
        }
    }
}

#[test]
fn a_malformed_store_is_a_defect_and_no_other_is_added() {
    let signature = signature();
    let info = &signer_infos(&signature)[0];
    let document = tlv(0x04, b"x");
    let specification = b"\x06\x02\x2a\x03".to_vec();
    for value in [
        tlv(0x30, &specification),
        tlv(0x30, &[&specification[..], b"\x0c\x01x"].concat()),
        tlv(0x30, &[b"\x0c\x01x".to_vec(), document.clone()].concat()),
        [0, 1]
            .map(|_| tlv(0x30, &[&specification[..], &document].concat()))
            .concat(),
    ] {
        let malformed = with_unsigned(info, &attribute(STORE_TLV, &value));
        let malformed = with_signer_infos(&signature, &[malformed]);
        let decoded = cades::decode(&malformed).unwrap();
        assert_eq!(decoded.signers()[0].signature_policy_store(), None);
        let oid = ObjectIdentifier::new_unwrap("0.4.0.19122.1.3");
        assert_eq!(decoded.defects(), [Defect::MalformedAttribute { oid }]);
        assert_eq!(
            add(&malformed, &store(b"x")).unwrap_err(),
            Error::SignaturePolicyStorePresent
        );
    }
}

#[test]
fn a_document_that_does_not_match_the_policy_hash_is_refused() {
    assert_eq!(
        add(&signature(), &store(b"another policy")).unwrap_err(),
        Error::PolicyDocumentMismatch
    );
}

#[test]
fn only_a_machine_readable_policy_may_hash_something_else() {
    let asn1 = tlv(0x30, b"\x04\x01x");
    for document in [
        &asn1[..],
        b"\xef\xbb\xbf<?xml version=\"1.0\"?>\n<p:SignaturePolicy xmlns:p=\"http://uri.etsi.org/19172/v1.1.1#\"/>",
        b"<SignaturePolicy xmlns=\"http://uri.etsi.org/2038/v1.1.1#\"/>",
    ] {
        assert!(add(&signature(), &store(document)).is_ok());
    }
    for document in [
        &[&asn1[..], b"x"].concat()[..],
        b"\x04\x01x",
        b"<html>http://example.org/policy</html>",
        b"see http://uri.etsi.org/19172/v1.1.1#",
        b"",
    ] {
        assert_eq!(
            add(&signature(), &store(document)),
            Err(Error::PolicyDocumentMismatch)
        );
    }
}

#[test]
fn a_signer_without_a_known_policy_hash_is_refused() {
    let content = Content::Attached(b"content");
    let implied = common::read("cades/decode/bb-detached-rsa-sha256-implied.p7m");
    let unknown = [
        sign(content, None),
        sign(content, Some(policy(vec![0; 32]))),
        implied,
    ];
    for signature in unknown {
        for store in [store(&policy_document()), local_store()] {
            assert_eq!(add(&signature, &store), Err(Error::UnknownPolicyHash));
        }
    }
}

#[test]
fn a_signer_takes_one_store_only() {
    let signature = add(&signature(), &local_store()).unwrap();
    assert_eq!(
        add(&signature, &store(&policy_document())),
        Err(Error::SignaturePolicyStorePresent)
    );
}

#[test]
fn a_uri_outside_ascii_is_an_error() {
    let store = SignaturePolicyStore::new(
        specification(),
        PolicyDocument::LocalUri("file:///política".to_owned()),
    );
    assert!(matches!(add(&signature(), &store), Err(Error::Encoding(_))));
}

#[test]
fn a_signature_that_does_not_decode_is_an_error() {
    assert!(matches!(
        add(&signature()[1..], &local_store()),
        Err(Error::MalformedSignature(_))
    ));
}

/// The signature with a second signer, of the AGE policy, and unsigned attributes in the first.
fn two_signers() -> Vec<u8> {
    let first = signature();
    let second = common::read("cades/bb-detached-ecdsa-p256-sha256-age.p7m");
    let unsigned = [
        attribute(b"\x06\x02\x2a\x04", b"\x04\x01b"),
        attribute(b"\x06\x02\x2a\x03", b"\x04\x01a"),
    ]
    .concat();
    let mut fields = signed_data(&first);
    let certificates = [
        &common::split(&fields[3]).1.to_vec()[..],
        common::split(&signed_data(&second)[3]).1,
    ]
    .concat();
    fields[3] = tlv(0xa0, &certificates);
    fields[4] = tlv(
        0x31,
        &[
            with_unsigned(&signer_infos(&first)[0], &unsigned),
            signer_infos(&second)[0].clone(),
        ]
        .concat(),
    );
    content_info(&fields)
}

#[test]
fn the_store_goes_to_the_signer_the_caller_chooses() {
    let before = two_signers();
    let decoded = cades::decode(&before).unwrap();
    for chosen in [0, 1] {
        let after =
            cades::add_signature_policy_store(&before, &SignerPath::signer(chosen), &local_store())
                .unwrap();
        let rewritten = cades::decode(&after).unwrap();
        assert_eq!(rewritten.signers().len(), 2);
        for (position, signer) in decoded.signers().iter().enumerate() {
            let found = rewritten
                .signers()
                .iter()
                .find(|s| s.signature_value() == signer.signature_value())
                .unwrap();
            assert_eq!(
                found.signature_policy_store(),
                (position == chosen).then_some(&local_store())
            );
            assert_eq!(found.signed_attributes(), signer.signed_attributes());
            assert_eq!(found.certificate(), signer.certificate());
            for attribute in signer.unsigned_attributes() {
                assert!(found.unsigned_attributes().contains(attribute));
            }
        }
    }
    assert_eq!(
        cades::add_signature_policy_store(&before, &SignerPath::signer(2), &local_store()),
        Err(Error::SignerNotFound {
            signer: 2,
            signers: 2
        })
    );
}

#[test]
fn a_countersigner_takes_the_store_of_its_own_policy() {
    let countersign = |signature: &[u8], target, document: &[u8]| {
        let pending = cades::countersign(
            signature,
            &[target],
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            &Options::default().signature_policy(policy_over(document)),
        )
        .unwrap();
        let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
        pending.complete(&[value]).unwrap()
    };
    let root = SignerPath::signer(0);
    let first = root.clone().countersignature(0);
    let nested = first.clone().countersignature(0);
    let before = countersign(
        &sign(Content::Attached(b"content"), None),
        root.clone(),
        b"first",
    );
    let before = countersign(&before, first.clone(), b"nested");
    let add = |path: &SignerPath, document: &[u8]| {
        cades::add_signature_policy_store(&before, path, &store(document))
    };

    assert_eq!(add(&root, b"first"), Err(Error::UnknownPolicyHash));
    assert_eq!(add(&nested, b"first"), Err(Error::PolicyDocumentMismatch));
    assert_eq!(
        add(&first.clone().countersignature(1), b"first"),
        Err(Error::SignerNotFound {
            signer: 1,
            signers: 1
        })
    );
    for (path, document) in [(&first, &b"first"[..]), (&nested, b"nested")] {
        let after = add(path, document).unwrap();
        assert_der(&after);
        let decoded = cades::decode(&after).unwrap();
        let countersigner = &decoded.signers()[0].countersignatures()[0];
        let found = [countersigner, &countersigner.countersignatures()[0]]
            .map(cades::Signer::signature_policy_store);
        let expected = store(document);
        assert_eq!(
            found,
            [&first, &nested].map(|p| (p == path).then_some(&expected))
        );
    }
}

#[test]
fn the_result_is_der_and_the_signed_bytes_stay() {
    let before = two_signers();
    let after = add(&before, &local_store()).unwrap();
    let infos = signer_infos(&after);
    assert!(infos.is_sorted());
    assert!(children(&signed_data(&after)[3]).is_sorted());
    assert_der(&after);
    for info in signer_infos(&before) {
        let fields = children(&info);
        let found = infos
            .iter()
            .map(|i| children(i))
            .find(|f| f[5] == fields[5]);
        assert_eq!(found.unwrap()[..6], fields[..6]);
    }
}

#[test]
fn signed_attributes_out_of_order_stay_so() {
    let signature = signature();
    let mut fields = children(&signer_infos(&signature)[0]);
    let mut attributes = children(&fields[3]);
    attributes.reverse();
    fields[3] = tlv(0xa0, &attributes.concat());
    let unordered = with_signer_infos(&signature, &[tlv(0x30, &fields.concat())]);
    let after = add(&unordered, &local_store()).unwrap();
    assert_eq!(children(&signer_infos(&after)[0])[3], fields[3]);
}

#[test]
fn a_signature_in_ber_gives_the_same_der() {
    for content in [Content::Detached(b"content"), Content::Attached(b"content")] {
        let der = sign(content, Some(policy_over(&policy_document())));
        let ber = common::indefinite(&der, &common::certificates());
        let store = store(&policy_document());
        assert_eq!(add(&ber, &store), add(&der, &store));
    }
}

#[test]
fn an_unsigned_attribute_in_ber_stays_as_received() {
    let signature = signature();
    let existing = b"\x30\x80\x06\x02\x2a\x03\x31\x80\x24\x80\x04\x01a\x00\x00\x00\x00\x00\x00";
    let info = with_unsigned(&signer_infos(&signature)[0], existing);
    let after = add(&with_signer_infos(&signature, &[info]), &local_store()).unwrap();
    assert!(after.windows(existing.len()).any(|w| w == existing));
    cades::decode(&after).unwrap();
}

#[test]
fn revocation_values_stay_and_the_version_is_that_of_rfc_5652() {
    // other certificates and CRLs, then attribute certificates, then nothing but `id-data`
    let other = tlv(0xa3, b"\x06\x02\x2a\x03\x05\x00");
    let crl = tlv(0x30, b"\x04\x01x");
    let other_crl = tlv(0xa1, b"\x06\x02\x2a\x03\x05\x00");
    for (certificate, crls, version) in [
        (vec![], vec![], 1),
        (vec![], crl.clone(), 1),
        (tlv(0xa1, b"\x04\x01x"), vec![], 3),
        (tlv(0xa2, b"\x04\x01x"), vec![], 4),
        (other, vec![], 5),
        (vec![], [other_crl, crl.clone()].concat(), 5),
    ] {
        let signature = signature();
        let mut fields = signed_data(&signature);
        let certificates = [common::split(&fields[3]).1, &certificate].concat();
        fields[3] = tlv(0xa0, &certificates);
        if !crls.is_empty() {
            fields.insert(4, tlv(0xa1, &crls));
        }
        let after = signed_data(&add(&content_info(&fields), &local_store()).unwrap());
        assert_eq!(after[0], [2, 1, version]);
        assert_eq!(after[1..3], fields[1..3]);
        assert_eq!(after.len(), fields.len());
        assert!(
            after[3]
                .windows(certificate.len().max(1))
                .any(|w| w == certificate || certificate.is_empty())
        );
        if !crls.is_empty() {
            let mut expected = elements(&crls);
            expected.sort();
            assert_eq!(children(&after[4]), expected);
        }
    }
}

#[test]
fn another_content_type_or_a_key_identifier_makes_version_3() {
    let before = signature();
    let mut fields = signed_data(&before);
    let tst_info = b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04";
    fields[2] = common::replace(&fields[2], &tlv(0x30, ID_DATA_TLV), &tlv(0x30, tst_info));
    let after = add(&content_info(&fields), &local_store()).unwrap();
    assert_eq!(signed_data(&after)[0], [2, 1, 3]);

    let mut info = children(&signer_infos(&before)[0]);
    info[0] = vec![2, 1, 3];
    info[1] = tlv(0x80, b"key");
    let by_key = with_signer_infos(&before, &[tlv(0x30, &info.concat())]);
    let after = add(&by_key, &local_store()).unwrap();
    assert_eq!(signed_data(&after)[0], [2, 1, 3]);
}

#[test]
fn a_signature_with_an_archive_time_stamp_is_refused() {
    let signature = signature();
    let info = &signer_infos(&signature)[0];
    for archive in [
        &b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x1b"[..],
        b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x30",
        b"\x06\x06\x04\x00\x8d\x45\x02\x04",
    ] {
        let stamped = with_unsigned(info, &attribute(archive, b"\x04\x01x"));
        let countersigned = with_unsigned(info, &attribute(COUNTERSIGNATURE_TLV, &stamped));
        for infos in [vec![info.clone(), stamped], vec![countersigned]] {
            assert_eq!(
                add(&with_signer_infos(&signature, &infos), &local_store()),
                Err(Error::ArchiveTimeStamp)
            );
        }
    }
    let countersigned = with_unsigned(info, &attribute(COUNTERSIGNATURE_TLV, info));
    assert!(
        add(
            &with_signer_infos(&signature, &[countersigned]),
            &local_store()
        )
        .is_ok()
    );
}

fn assert_golden(name: &str, signature: &[u8]) {
    common::assert_golden(&format!("cades/{name}.p7m"), signature);
    let mut tampered = signature.to_vec();
    let at = tampered
        .windows(10)
        .position(|w| w == b"2610211200")
        .unwrap();
    tampered[at + 3] = b'1';
    common::assert_golden(&format!("cades/{name}-tampered.p7m"), &tampered);
}

#[test]
fn a_signature_with_a_policy_store_matches_the_golden_vectors() {
    let signed = add(&signature(), &store(&policy_document())).unwrap();
    assert_golden("bb-detached-rsa-sha256-policy-store", &signed);
    let altered = common::replace(&signed, b"Signature policy", b"signature policy");
    common::assert_golden(
        "cades/bb-detached-rsa-sha256-policy-store-altered.p7m",
        &altered,
    );
    let signed = add(&signature(), &local_store()).unwrap();
    common::assert_golden("cades/bb-detached-rsa-sha256-policy-uri-store.p7m", &signed);
}

/// Neither the AGE policy's SHA-1 nor AutoFirma's bytes stand in the way.
#[test]
fn the_age_policy_of_an_autofirma_signature_takes_any_document() {
    for key in ["rsa", "ecdsa"] {
        let before = common::read(&format!("autofirma/attached-{key}-age.p7s"));
        let store = store(&policy_document());
        let after = add(&before, &store).unwrap();
        let ber = common::indefinite(&before, &common::certificates());
        assert_eq!(add(&ber, &store).as_ref(), Ok(&after));
        assert_eq!(
            children(&signer_infos(&after)[0])[..6],
            children(&signer_infos(&before)[0])[..6]
        );
        common::assert_golden(
            &format!("cades/autofirma-{key}-age-policy-store.p7m"),
            &after,
        );
    }
}
