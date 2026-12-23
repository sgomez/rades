//! `kid`, `x5t#o`, the certificate chain in `x5c` and `cty` (TS 119 182-1, sections 5.1.3 to
//! 5.1.8, 5.2.2.2).

use crate::common;

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use der::{Decode, Encode};
use rades::jades::{self, Jws, Options, Payload, Serialization};
use rades::{DigestAlgorithm, Error, SignatureAlgorithm, SigningTime};
use sha2::{Digest, Sha384, Sha512};
use sha3::Sha3_256;

const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);

fn sign(serialization: Serialization, options: &Options) -> Result<Jws, Error> {
    let pending = jades::sign(
        Payload::Attached(b"Hello, JAdES!\n"),
        serialization,
        &common::certificate("signer-rsa"),
        RS256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        options,
    )?;
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    Ok(Jws::open(&pending.complete(&[value])?).unwrap())
}

const SERIALIZATIONS: [Serialization; 3] = [
    Serialization::Compact,
    Serialization::Flattened,
    Serialization::General,
];

#[test]
fn kid_is_the_base64_of_the_der_issuer_serial() {
    let der = common::certificate_der("signer-rsa");
    let certificate = x509_cert::Certificate::from_der(&der).unwrap();
    let tbs = certificate.tbs_certificate();
    let name = common::der_tlv(0xA4, &tbs.issuer().to_der().unwrap());
    let expected = common::der_tlv(
        0x30,
        &[
            common::der_tlv(0x30, &name),
            tbs.serial_number().to_der().unwrap(),
        ]
        .concat(),
    );
    for serialization in SERIALIZATIONS {
        let jws = sign(serialization, &Options::default().key_identifier()).unwrap();
        let signature = &jws.signatures()[0];
        assert_eq!(
            signature.kid(),
            Some(Base64::encode_string(&expected).as_str())
        );
        assert!(
            String::from_utf8_lossy(signature.protected_header()).contains("\"kid\":\""),
            "kid is protected"
        );
    }
}

#[test]
fn no_kid_by_default() {
    let jws = sign(Serialization::Compact, &Options::default()).unwrap();
    assert_eq!(jws.signatures()[0].kid(), None);
    assert_eq!(jws.signatures()[0].header_member("kid"), None);
}

#[test]
fn x5t_o_replaces_x5t_s256_with_the_digest_chosen() {
    let der = common::certificate_der("signer-rsa");
    let cases: [(DigestAlgorithm, &str, Vec<u8>); 3] = [
        (
            DigestAlgorithm::Sha384,
            "sha-384",
            Sha384::digest(&der).to_vec(),
        ),
        (
            DigestAlgorithm::Sha512,
            "sha-512",
            Sha512::digest(&der).to_vec(),
        ),
        (
            DigestAlgorithm::Sha3_256,
            "sha3-256",
            Sha3_256::digest(&der).to_vec(),
        ),
    ];
    for (digest, name, expected) in cases {
        let jws = sign(Serialization::Flattened, &Options::default().x5t_o(digest)).unwrap();
        let signature = &jws.signatures()[0];
        let read = signature.x5t_o().unwrap();
        assert_eq!(read.digest_method(), name);
        assert_eq!(read.digest(), expected);
        assert_eq!(signature.x5t_s256(), None);
        assert_eq!(signature.header_member("x5t#S256"), None);
        assert_eq!(
            signature.header_member("x5t#o").unwrap(),
            format!(
                r#"{{"digAlg":"{name}","digVal":"{}"}}"#,
                Base64UrlUnpadded::encode_string(&expected)
            )
            .as_bytes()
        );
        assert_eq!(signature.defects(), &[]);
    }
}

#[test]
fn x5t_o_with_sha256_is_refused() {
    let result = sign(
        Serialization::Compact,
        &Options::default().x5t_o(DigestAlgorithm::Sha256),
    );
    assert!(matches!(result, Err(Error::JwsCertificateDigestIsSha256)));
}

#[test]
fn the_chain_follows_the_signers_certificate_in_x5c() {
    let intermediate =
        rades::Certificate::from_der(&common::certificate_der("intermediate")).unwrap();
    let root = common::certificate("root");
    let jws = sign(
        Serialization::General,
        &Options::default().certificate_chain([intermediate.clone(), root.clone()]),
    )
    .unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(
        signature.certificates(),
        [common::certificate("signer-rsa"), intermediate, root].as_slice()
    );
    assert_eq!(signature.defects(), &[]);
}

#[test]
fn x5c_holds_only_the_signer_without_a_chain() {
    let jws = sign(Serialization::Compact, &Options::default()).unwrap();
    assert_eq!(
        jws.signatures()[0].certificates(),
        [common::certificate("signer-rsa")].as_slice()
    );
}

#[test]
fn cty_is_written_and_read_back() {
    for serialization in SERIALIZATIONS {
        let jws = sign(
            serialization,
            &Options::default().content_type("text/plain"),
        )
        .unwrap();
        let signature = &jws.signatures()[0];
        assert_eq!(signature.content_type(), Some("text/plain"));
        assert_eq!(
            signature.header_member("cty"),
            Some(&br#""text/plain""#[..])
        );
    }
}

#[test]
fn no_cty_by_default() {
    let jws = sign(Serialization::Compact, &Options::default()).unwrap();
    assert_eq!(jws.signatures()[0].content_type(), None);
}

#[test]
fn cty_is_refused_with_sig_d() {
    let references = [jades::Reference::new("first.txt", b"x")];
    let result = jades::sign(
        Payload::References {
            mechanism: jades::Mechanism::ObjectIdByUri,
            references: &references,
        },
        Serialization::Flattened,
        &common::certificate("signer-rsa"),
        RS256,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        &Options::default().content_type("text/plain"),
    );
    assert!(matches!(result, Err(Error::ContentTypeWithSigD)));
}

#[test]
fn a_list_of_legacy_digests_keeps_the_options_set_before_it() {
    let options = Options::default().key_identifier().legacy_digests([]);
    let jws = sign(Serialization::Compact, &options).unwrap();
    assert!(jws.signatures()[0].kid().is_some());
}
