//! The `signer-location` and `signer-attributes-v2` attributes of CAdES B-B (EN 319 122-1, sections 5.2.5 and 5.2.6).

use crate::common;

use common::cms::{attribute as encoded_attribute, children, resigned, tlv};
use der::asn1::{ObjectIdentifier, SetOfVec};
use der::{Decode, Encode};
use rades::cades::{self, Certificates, Content, Defect, Options};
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
fn empty_text_is_rejected() {
    for (location, field) in [
        (SignerLocation::new().country(""), "country"),
        (SignerLocation::new().locality(""), "locality"),
        (
            SignerLocation::new().postal_address(["Line1", ""]),
            "postal address line",
        ),
    ] {
        assert_eq!(
            detached(&Options::default().signer_location(location)).unwrap_err(),
            Error::EmptyText { field }
        );
    }
    let roles = SignerAttributesV2::claimed_roles(["supplier", ""]);
    let error = detached(&Options::default().signer_attributes(roles)).unwrap_err();
    assert_eq!(error, Error::EmptyText { field: "role" });
    assert_eq!(error.to_string(), "role is empty");
}

/// A signature with this value in the signed attribute `oid`.
fn signed_with_value(oid: &str, value: &[u8]) -> Vec<u8> {
    let oid = ObjectIdentifier::new_unwrap(oid).to_der().unwrap();
    let signature = sign(Content::Attached(b"hello"), &golden_options());
    resigned(&signature, |attributes| {
        attributes.retain(|a| children(a)[0] != oid);
        attributes.push(encoded_attribute(&oid, value));
    })
}

/// "Añ" in each choice of `DirectoryString`, the `PrintableString` without its "ñ".
fn directory_strings() -> [(Vec<u8>, &'static str); 5] {
    [
        (tlv(0x14, b"A\xf1"), "Añ"),
        (tlv(0x13, b"A"), "A"),
        (tlv(0x1c, b"\0\0\0A\0\0\0\xf1"), "Añ"),
        (tlv(0x0c, "Añ".as_bytes()), "Añ"),
        (tlv(0x1e, b"\0A\0\xf1"), "Añ"),
    ]
}

#[test]
fn a_location_is_read_in_every_directory_string() {
    for (encoded, text) in directory_strings() {
        let location = [
            tlv(0xa0, &encoded),
            tlv(0xa1, &encoded),
            tlv(0xa2, &tlv(0x30, &encoded)),
        ]
        .concat();
        let signature = signed_with_value(SIGNER_LOCATION, &tlv(0x30, &location));
        let decoded = cades::decode(&signature).unwrap();
        let expected = SignerLocation::new()
            .country(text)
            .locality(text)
            .postal_address([text]);
        assert_eq!(decoded.signers()[0].signer_location(), Some(&expected));
    }
}

#[test]
fn a_role_is_read_in_every_directory_string() {
    let role = b"\x06\x03\x55\x04\x48";
    for (encoded, text) in directory_strings() {
        let claimed = tlv(0x30, &encoded_attribute(role, &encoded));
        let value = tlv(0x30, &tlv(0xa0, &claimed));
        let signature = signed_with_value(SIGNER_ATTRIBUTES_V2, &value);
        let decoded = cades::decode(&signature).unwrap();
        let attributes = decoded.signers()[0].signer_attributes().unwrap();
        assert_eq!(attributes.roles(), [text]);
    }
}

#[test]
fn a_malformed_location_is_a_defect() {
    for value in [
        tlv(0x30, &tlv(0xa0, &tlv(0x1c, b"\0\0A"))),
        tlv(0x30, &tlv(0xa0, &tlv(0x1c, b"\0\x11\0\0"))),
        tlv(0x30, &tlv(0xa0, &tlv(0x02, b"\x01"))),
        tlv(0x30, &tlv(0xa3, &tlv(0x0c, b"A"))),
    ] {
        let decoded = cades::decode(&signed_with_value(SIGNER_LOCATION, &value)).unwrap();
        assert_eq!(decoded.signers()[0].signer_location(), None);
        assert!(matches!(
            decoded.defects(),
            [Defect::MalformedAttribute { .. }]
        ));
    }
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

fn decoded_attributes(claimed: &[u8]) -> SignerAttributesV2 {
    let value = tlv(0x30, &tlv(0xa0, &tlv(0x30, claimed)));
    let signature = signed_with_value(SIGNER_ATTRIBUTES_V2, &value);
    let decoded = cades::decode(&signature).unwrap();
    decoded.signers()[0].signer_attributes().unwrap().clone()
}

fn role(value: &[u8]) -> Vec<u8> {
    encoded_attribute(b"\x06\x03\x55\x04\x48", value)
}

fn role_syntax(authority: bool) -> Vec<u8> {
    let name = tlv(0xa1, &tlv(0x86, b"urn:example:auditor"));
    let authority = if authority {
        tlv(0xa0, &tlv(0xa6, &tlv(0x86, b"urn:example:authority")))
    } else {
        Vec::new()
    };
    tlv(0x30, &[authority, name].concat())
}

#[test]
fn a_role_that_is_not_text_comes_back_as_der() {
    for authority in [false, true] {
        let syntax = role_syntax(authority);
        let claimed = [role(&tlv(0x0c, b"first")), role(&syntax)].concat();
        let attributes = decoded_attributes(&claimed);
        assert_eq!(attributes.roles(), ["first"]);
        assert_eq!(attributes.unreadable_roles(), [syntax]);
    }
}

#[test]
fn a_malformed_role_comes_back_as_der_and_the_rest_is_read() {
    let malformed = tlv(0x0c, b"\xff\xfe");
    let attributes = decoded_attributes(&[role(&malformed), role(&tlv(0x0c, b"last"))].concat());
    assert_eq!(attributes.roles(), ["last"]);
    assert_eq!(attributes.unreadable_roles(), [malformed]);
}

#[test]
fn several_unreadable_roles_keep_their_order() {
    let (first, second) = (role_syntax(false), role_syntax(true));
    let attributes = decoded_attributes(&[role(&first), role(&second)].concat());
    assert_eq!(attributes.unreadable_roles(), [first, second]);
}

#[test]
fn an_unreadable_role_in_ber_comes_back_in_der() {
    let syntax = role_syntax(false);
    let ber = [&[0x30, 0x80][..], &syntax[2..], &[0, 0]].concat();
    let attributes = decoded_attributes(&role(&ber));
    assert_eq!(attributes.unreadable_roles(), [syntax]);
}

#[test]
fn readable_roles_report_no_unreadable_role() {
    let attributes = decoded_attributes(&role(&tlv(0x0c, b"first")));
    assert_eq!(attributes.unreadable_roles(), [] as [Vec<u8>; 0]);
}

fn with_attributes(claimed: &[u8], extra: &[u8]) -> SignerAttributesV2 {
    let value = tlv(
        0x30,
        &[tlv(0xa0, &tlv(0x30, claimed)), extra.to_vec()].concat(),
    );
    let signature = signed_with_value(SIGNER_ATTRIBUTES_V2, &value);
    let decoded = cades::decode(&signature).unwrap();
    decoded.signers()[0].signer_attributes().unwrap().clone()
}

fn lossy_attributes() -> Vec<SignerAttributesV2> {
    let readable = role(&tlv(0x0c, b"first"));
    let certified = tlv(0xa1, &tlv(0x30, &tlv(0x04, b"abcdefg")));
    let mut attributes = vec![
        with_attributes(&readable, &certified),
        with_attributes(&[], &certified),
    ];
    attributes.extend(unwritable_attributes());
    attributes
}

/// Decoded attributes no format can sign again.
pub(crate) fn unwritable_attributes() -> Vec<SignerAttributesV2> {
    let readable = role(&tlv(0x0c, b"first"));
    let assertions = tlv(0xa2, &tlv(0x30, &tlv(0x04, b"wxyz")));
    let unreadable = role(&role_syntax(false));
    let other = encoded_attribute(b"\x06\x03\x2a\x03\x04", &tlv(0x0c, b"claim"));
    vec![
        with_attributes(&readable, &assertions),
        with_attributes(&[], &assertions),
        with_attributes(&unreadable, &[]),
        with_attributes(&[readable.clone(), unreadable].concat(), &[]),
        with_attributes(&other, &[]),
        with_attributes(&[readable, other].concat(), &[]),
    ]
}

#[test]
fn signing_with_attributes_it_cannot_create_is_refused() {
    for attributes in lossy_attributes() {
        let error = detached(&Options::default().signer_attributes(attributes)).unwrap_err();
        assert_eq!(error, Error::UnsupportedSignerAttributes);
        assert_eq!(
            error.to_string(),
            "signer attributes hold parts that cannot be created"
        );
    }
}

#[test]
fn co_signing_and_countersigning_refuse_them_too() {
    let signature = sign(Content::Attached(b"hello"), &golden_options());
    let attributes = lossy_attributes().remove(0);
    let options = Options::default().signer_attributes(attributes);
    let certificate = common::certificate("signer-rsa");
    let time = SigningTime::from_unix_seconds(SIGNING_TIME).unwrap();
    let co_sign = cades::co_sign(&signature, None, &certificate, RSA_SHA256, time, &options);
    assert_eq!(co_sign.unwrap_err(), Error::UnsupportedSignerAttributes);
    let counter = cades::countersign(
        &signature,
        &[cades::SignerPath::signer(0)],
        &certificate,
        RSA_SHA256,
        time,
        &options,
    );
    assert_eq!(counter.unwrap_err(), Error::UnsupportedSignerAttributes);
}

#[test]
fn decoded_attributes_with_readable_roles_still_sign_to_the_same_bytes() {
    let attributes = decoded_attributes(&role(&tlv(0x0c, b"supplier")));
    let rebuilt = detached(&Options::default().signer_attributes(attributes)).unwrap();
    let built = detached(
        &Options::default().signer_attributes(SignerAttributesV2::claimed_roles(["supplier"])),
    )
    .unwrap();
    assert_eq!(rebuilt.data_to_sign(), built.data_to_sign());
}
