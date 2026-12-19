//! `sigPl` (TS 119 182-1, section 5.2.4): the place of signing as a schema.org `PostalAddress`.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::jades::{self, Jws, Options, Payload, PostalAddress, Serialization};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn sign(options: &Options) -> Vec<u8> {
    let pending = jades::sign(
        Payload::Attached(b"Hello, JAdES!\n"),
        Serialization::Compact,
        &common::certificate("signer-rsa"),
        RS256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        options,
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn sigpl(jws: &Jws) -> String {
    String::from_utf8(jws.signatures()[0].header_member("sigPl").unwrap().to_vec()).unwrap()
}

#[test]
fn every_field_is_written_in_schema_order_and_read_back() {
    let address = PostalAddress::default()
        .with_street_address("1 Test Street")
        .with_post_office_box_number("PO 7")
        .with_postal_code("00000")
        .with_address_locality("Testville")
        .with_address_region("Testshire")
        .with_address_country("ES");
    let jws = Jws::open(&sign(&Options::default().place(address.clone()))).unwrap();
    assert_eq!(
        sigpl(&jws),
        r#"{"streetAddress":"1 Test Street","postOfficeBoxNumber":"PO 7","postalCode":"00000","addressLocality":"Testville","addressRegion":"Testshire","addressCountry":"ES"}"#
    );
    assert_eq!(jws.signatures()[0].place(), Some(address));
}

#[test]
fn only_the_fields_given_are_written() {
    let address = PostalAddress::default()
        .with_address_locality("Testville")
        .with_address_country("ES");
    let jws = Jws::open(&sign(&Options::default().place(address.clone()))).unwrap();
    assert_eq!(
        sigpl(&jws),
        r#"{"addressLocality":"Testville","addressCountry":"ES"}"#
    );
    let read = jws.signatures()[0].place().unwrap();
    assert_eq!(read.address_locality(), Some("Testville"));
    assert_eq!(read.address_country(), Some("ES"));
    assert_eq!(read.street_address(), None);
    assert_eq!(read, address);
}

#[test]
fn no_place_leaves_sigpl_out() {
    let jws = Jws::open(&sign(&Options::default())).unwrap();
    assert_eq!(jws.signatures()[0].header_member("sigPl"), None);
    assert_eq!(jws.signatures()[0].place(), None);
}

fn opened(header: &str) -> Jws {
    let text = format!(
        "{}.{}.{}",
        Base64UrlUnpadded::encode_string(header.as_bytes()),
        Base64UrlUnpadded::encode_string(b"x"),
        Base64UrlUnpadded::encode_string(b"v")
    );
    Jws::open(text.as_bytes()).unwrap()
}

#[test]
fn what_does_not_convert_without_loss_stays_raw() {
    for sigpl in [
        r#"{"addressCountry":"ES","telephone":"1"}"#,
        r#"{"addressCountry":7}"#,
        r#"["ES"]"#,
    ] {
        let jws = opened(&format!(r#"{{"alg":"RS256","sigPl":{sigpl}}}"#));
        let signature = &jws.signatures()[0];
        assert_eq!(signature.place(), None, "{sigpl}");
        assert_eq!(signature.header_member("sigPl"), Some(sigpl.as_bytes()));
    }
}
