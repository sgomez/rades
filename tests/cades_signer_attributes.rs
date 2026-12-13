//! The `signer-location` and `signer-attributes-v2` attributes of CAdES B-B (EN 319 122-1, sections 5.11.2 and 5.11.3).

mod common;

use der::asn1::{ObjectIdentifier, SetOfVec};
use der::{Decode, Encode};
use rades::cades::{self, Certificates, Content, Options};
use rades::{
    DigestAlgorithm, Error, SignatureAlgorithm, SignerAttributesV2, SignerLocation, SigningTime,
};
use x509_cert::attr::Attribute;

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const SIGNING_TIME: u64 = 1_792_584_000;
const SIGNER_LOCATION: &str = "1.2.840.113549.1.9.16.2.17";
const SIGNER_ATTRIBUTES_V2: &str = "0.4.0.19122.1.1";

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn lines(count: usize) -> Vec<String> {
    (1..=count).map(|n| format!("Line{n}")).collect()
}

fn full_location() -> SignerLocation {
    SignerLocation::new()
        .country("LU")
        .locality("Kehlen")
        .postal_address(lines(2))
}

fn pending(content: Content<'_>, options: &Options) -> Result<cades::PendingSignature, Error> {
    cades::sign(
        content,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        options,
    )
}

fn detached(options: &Options) -> Result<cades::PendingSignature, Error> {
    pending(
        Content::Detached(&common::read("cades/content.txt")),
        options,
    )
}

fn sign(content: Content<'_>, options: &Options) -> Vec<u8> {
    let pending = pending(content, options).unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn attribute(pending: &cades::PendingSignature, oid: &str) -> Option<Vec<u8>> {
    let attributes = SetOfVec::<Attribute>::from_der(pending.data_to_sign()[0].bytes()).unwrap();
    let oid = ObjectIdentifier::new_unwrap(oid);
    let attribute = attributes.iter().find(|a| a.oid == oid)?;
    Some(attribute.values.get(0).unwrap().to_der().unwrap())
}

#[test]
fn a_signer_location_is_encoded_as_in_en_319_122_1() {
    let pending = detached(&Options::default().signer_location(full_location())).unwrap();
    let expected = hex(concat!(
        "3022",
        "a004",
        "0c024c55",
        "a108",
        "0c064b65686c656e",
        "a210",
        "300e",
        "0c054c696e6531",
        "0c054c696e6532",
    ));
    assert_eq!(attribute(&pending, SIGNER_LOCATION), Some(expected));
}

#[test]
fn each_field_of_a_signer_location_is_optional_but_not_all() {
    let pending =
        detached(&Options::default().signer_location(SignerLocation::new().locality("Kehlen")))
            .unwrap();
    assert_eq!(
        attribute(&pending, SIGNER_LOCATION),
        Some(hex("30 0a a1 08 0c064b65686c656e"
            .replace(' ', "")
            .as_str()))
    );
    let empty = detached(&Options::default().signer_location(SignerLocation::new()));
    assert_eq!(empty.unwrap_err(), Error::EmptySignerLocation);
}

#[test]
fn a_postal_address_has_one_to_six_lines() {
    for count in [1, 6] {
        let location = SignerLocation::new().postal_address(lines(count));
        assert!(detached(&Options::default().signer_location(location)).is_ok());
    }
    for count in [0, 7] {
        let location = SignerLocation::new()
            .country("LU")
            .postal_address(lines(count));
        assert_eq!(
            detached(&Options::default().signer_location(location)).unwrap_err(),
            Error::PostalAddressLines { actual: count }
        );
    }
}

#[test]
fn claimed_roles_are_encoded_as_x509_role_attributes() {
    let options =
        Options::default().signer_attributes(SignerAttributesV2::claimed_roles(["supplier"]));
    let expected = hex(concat!(
        "3017",
        "a015",
        "3013",
        "3011",
        "0603550448",
        "310a",
        "0c08",
        "737570706c696572",
    ));
    assert_eq!(
        attribute(&detached(&options).unwrap(), SIGNER_ATTRIBUTES_V2),
        Some(expected)
    );
}

#[test]
fn several_roles_are_several_attributes_in_the_order_given() {
    let roles = SignerAttributesV2::claimed_roles(["supplier", "auditor"]);
    let signature = sign(
        Content::Attached(b"x"),
        &Options::default().signer_attributes(roles),
    );
    let decoded = cades::decode(&signature).unwrap();
    let attributes = decoded.signers()[0].signer_attributes().unwrap();
    assert_eq!(attributes.roles(), ["supplier", "auditor"]);
}

#[test]
fn an_empty_list_of_roles_is_rejected() {
    let roles = SignerAttributesV2::claimed_roles(Vec::<String>::new());
    assert_eq!(
        detached(&Options::default().signer_attributes(roles)).unwrap_err(),
        Error::NoClaimedRoles
    );
}

#[test]
fn decoding_returns_the_location_and_the_roles() {
    let options = Options::default()
        .signer_location(full_location())
        .signer_attributes(SignerAttributesV2::claimed_roles(["supplier"]));
    let signature = sign(Content::Attached(b"hello"), &options);
    let decoded = cades::decode(&signature).unwrap();
    let signer = &decoded.signers()[0];
    let location = signer.signer_location().unwrap();
    assert_eq!(location.country_name(), Some("LU"));
    assert_eq!(location.locality_name(), Some("Kehlen"));
    assert_eq!(location.postal_address_lines(), Some(&lines(2)[..]));
    let attributes = signer.signer_attributes().unwrap();
    assert_eq!(attributes.roles(), ["supplier"]);
    assert!(attributes.certified_attributes().is_none());
    assert!(attributes.signed_assertions().is_none());
}

#[test]
fn a_signature_without_them_has_neither() {
    let signature = sign(Content::Attached(b"hello"), &Options::default());
    let signer = &cades::decode(&signature).unwrap().signers()[0].clone();
    assert!(signer.signer_location().is_none());
    assert!(signer.signer_attributes().is_none());
}

#[test]
fn they_work_with_every_content_mode_and_the_other_options() {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(b"hello");
    let contents = [
        Content::Detached(b"hello"),
        Content::Attached(b"hello"),
        Content::Digest {
            algorithm: DigestAlgorithm::Sha256,
            digest: &digest,
        },
    ];
    let options = Options::default()
        .mime_type("text/plain")
        .certificates(Certificates::None)
        .signer_location(full_location())
        .signer_attributes(SignerAttributesV2::claimed_roles(["supplier"]));
    for content in contents {
        let decoded = cades::decode(&sign(content, &options)).unwrap();
        let signer = &decoded.signers()[0];
        assert!(signer.signer_location().is_some());
        assert!(signer.signer_attributes().is_some());
    }
}

#[test]
fn certified_attributes_and_signed_assertions_come_back_as_raw_bytes() {
    let roles = SignerAttributesV2::claimed_roles(["supplier"]);
    let mut signature = sign(
        Content::Attached(b"hello"),
        &Options::default().signer_attributes(roles),
    );
    let original = hex("3017a015301330110603550448310a0c08737570706c696572");
    let foreign = hex(concat!(
        "3017",
        "a10b30090407",
        "61626364656667",
        "a20830060404",
        "7778797a",
    ));
    let at = signature
        .windows(original.len())
        .position(|w| w == original)
        .unwrap();
    signature[at..at + original.len()].copy_from_slice(&foreign);
    let decoded = cades::decode(&signature).unwrap();
    let attributes = decoded.signers()[0].signer_attributes().unwrap();
    assert_eq!(attributes.roles(), [] as [String; 0]);
    assert_eq!(
        attributes.certified_attributes(),
        Some(&hex("300904076162636465 6667".replace(' ', "").as_str())[..])
    );
    assert_eq!(
        attributes.signed_assertions(),
        Some(&hex("30060404 7778797a".replace(' ', "").as_str())[..])
    );
}

fn golden_options() -> Options {
    Options::default()
        .signer_location(full_location())
        .signer_attributes(SignerAttributesV2::claimed_roles(["supplier"]))
}

#[test]
fn a_signature_with_both_matches_the_golden_vector() {
    let content = common::read("cades/content.txt");
    let signature = sign(Content::Detached(&content), &golden_options());
    common::assert_golden(
        "cades/bb-detached-rsa-sha256-signer-attributes.p7m",
        &signature,
    );
    let at = signature.windows(8).position(|w| w == b"supplier").unwrap();
    let mut tampered = signature;
    tampered[at] = b'S';
    common::assert_golden(
        "cades/bb-detached-rsa-sha256-signer-attributes-tampered.p7m",
        &tampered,
    );
}
