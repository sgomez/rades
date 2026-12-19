//! The signer's production place and claimed roles in XAdES B-B, through the public API.

use crate::common;

use rades::cades;
use rades::xades::{self, Options};
use rades::{
    DigestAlgorithm, Error, SignatureAlgorithm, SignerAttributesV2, SignerLocation, SigningTime,
};

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn pending(options: &Options) -> Result<xades::PendingSignature, Error> {
    xades::sign_enveloping(
        b"hello",
        "text/plain",
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(1_792_584_000).unwrap(),
        options,
    )
}

fn sign(options: &Options) -> String {
    let pending = pending(options).unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    String::from_utf8(pending.complete(&[value]).unwrap()).unwrap()
}

fn location() -> SignerLocation {
    SignerLocation::new()
        .country("ES")
        .locality("Testville")
        .postal_address(["1 Test Street", "Test Province", "00000"])
}

#[test]
fn the_production_place_is_written_in_v2_form_before_the_roles() {
    let options = Options::default()
        .production_place(location())
        .signer_attributes(SignerAttributesV2::claimed_roles(["supplier", "tester"]));
    let xml = sign(&options);
    assert!(
        xml.contains(
            "</xades:SigningCertificateV2><xades:SignatureProductionPlaceV2>\
             <xades:City>Testville</xades:City><xades:StreetAddress>1 Test Street\
             </xades:StreetAddress><xades:StateOrProvince>Test Province</xades:StateOrProvince>\
             <xades:PostalCode>00000</xades:PostalCode><xades:CountryName>ES</xades:CountryName>\
             </xades:SignatureProductionPlaceV2><xades:SignerRoleV2><xades:ClaimedRoles>\
             <xades:ClaimedRole>supplier</xades:ClaimedRole><xades:ClaimedRole>tester\
             </xades:ClaimedRole></xades:ClaimedRoles></xades:SignerRoleV2>\
             </xades:SignedSignatureProperties>"
        ),
        "{xml}"
    );
    assert!(!xml.contains("<xades:SignatureProductionPlace>"));
    assert!(!xml.contains("<xades:SignerRole>"));
}

#[test]
fn they_are_read_back_and_signed() {
    let options = Options::default()
        .production_place(location())
        .signer_attributes(SignerAttributesV2::claimed_roles(["supplier"]));
    let xml = sign(&options);
    let document = xades::Document::open(xml.as_bytes()).unwrap();
    let [signature] = document.signatures() else {
        panic!("one signature expected");
    };
    assert_eq!(signature.signer_location(), Some(&location()));
    assert_eq!(
        signature.signer_attributes(),
        Some(&SignerAttributesV2::claimed_roles(["supplier"]))
    );
    assert_ne!(xml, sign(&Options::default()));
}

#[test]
fn an_empty_location_is_refused() {
    let options = Options::default().production_place(SignerLocation::new());
    assert_eq!(pending(&options).unwrap_err(), Error::EmptySignerLocation);
}

#[test]
fn a_postal_address_with_more_than_three_lines_is_refused() {
    let place = SignerLocation::new().postal_address(["a", "b", "c", "d"]);
    let options = Options::default().production_place(place);
    assert_eq!(
        pending(&options).unwrap_err(),
        Error::XadesPostalAddressLines { actual: 4 }
    );
}

#[test]
fn no_role_is_refused() {
    let options =
        Options::default().signer_attributes(SignerAttributesV2::claimed_roles::<&str>([]));
    assert_eq!(pending(&options).unwrap_err(), Error::NoClaimedRoles);
}

/// Attributes decoded from a CAdES signature whose `signer-attributes-v2` holds a signed assertion.
fn decoded_with_assertion() -> SignerAttributesV2 {
    let roles = SignerAttributesV2::claimed_roles(["supplier"]);
    let options = cades::Options::default().signer_attributes(roles);
    let pending = cades::sign(
        cades::Content::Attached(b"hello"),
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(1_792_584_000).unwrap(),
        &options,
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    let original = [
        0x30, 0x17, 0xa0, 0x15, 0x30, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x48, 0x31, 0x0a,
        0x0c, 0x08, b's', b'u', b'p', b'p', b'l', b'i', b'e', b'r',
    ];
    let foreign = [
        0x30, 0x17, 0xa1, 0x0b, 0x30, 0x09, 0x04, 0x07, b'a', b'b', b'c', b'd', b'e', b'f', b'g',
        0xa2, 0x08, 0x30, 0x06, 0x04, 0x04, b'x', b'y', b'z', b'z',
    ];
    let altered = common::replace(&signature, &original, &foreign);
    cades::decode(&altered).unwrap().signers()[0]
        .signer_attributes()
        .unwrap()
        .clone()
}

#[test]
fn certified_attributes_and_signed_assertions_cannot_be_expressed() {
    let attributes = decoded_with_assertion();
    assert!(attributes.signed_assertions().is_some());
    let options = Options::default().signer_attributes(attributes);
    assert_eq!(
        pending(&options).unwrap_err(),
        Error::UnsupportedSignerAttributes
    );
}

#[test]
fn text_is_escaped() {
    let options = Options::default()
        .signer_attributes(SignerAttributesV2::claimed_roles(["a<b&c"]))
        .production_place(SignerLocation::new().locality("x<y"));
    let xml = sign(&options);
    assert!(xml.contains("<xades:ClaimedRole>a&lt;b&amp;c</xades:ClaimedRole>"));
    assert!(xml.contains("<xades:City>x&lt;y</xades:City>"));
}
