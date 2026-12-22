//! What `Jws::validate` finds of each signature: its value, its content, its algorithms and its
//! countersignatures. `jades_identification` has what it finds of its certificate.

use crate::common;

use std::time::Duration;

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use rades::cades::SignerPath;
use rades::jades::{self, Jws, Mechanism, Options, Payload, Reference, Serialization};
use rades::validation::{
    Context, FindingKind, JudgedAt, Material, ReadAlgorithm, SignatureReport, SignedObject,
    SubIndication,
};
use rades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// `iat` of every signature, in Unix seconds.
pub(crate) const TIME: u64 = 1_792_584_000;
/// 2026-10-21T12:00:00Z, within the test signers' validity.
pub(crate) const NOW: Duration = Duration::from_secs(TIME);
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ES256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
const SERIALIZATIONS: [Serialization; 3] = [
    Serialization::Compact,
    Serialization::Flattened,
    Serialization::General,
];

pub(crate) fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn sign_with(
    payload: Payload<'_>,
    serialization: Serialization,
    signer: &str,
    algorithm: SignatureAlgorithm,
    options: &Options,
) -> Vec<u8> {
    let pending = jades::sign(
        payload,
        serialization,
        &common::certificate(signer),
        algorithm,
        SigningTime::from_unix_seconds(TIME).unwrap(),
        options,
    )
    .unwrap();
    let data = &pending.data_to_sign()[0];
    let value = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1(signer, data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss(signer, data),
        SignatureAlgorithm::Ed25519 => common::sign_ed25519(signer, data),
        _ => common::sign_ecdsa(signer, data),
    };
    pending.complete(&[value]).unwrap()
}

fn sign(payload: Payload<'_>) -> Vec<u8> {
    let serialization = Serialization::Flattened;
    sign_with(payload, serialization, "signer-rsa", RS256, &Options::default())
}

/// The members of a protected header that identify a signer by its `x5t#S256` and `x5c`.
pub(crate) fn certificate_members(signer: &str) -> String {
    use sha2::Digest as _;
    let der = common::certificate_der(signer);
    format!(
        r#""x5t#S256":"{}","x5c":["{}"]"#,
        b64url(&sha2::Sha256::digest(&der)),
        Base64::encode_string(&der)
    )
}

/// A flattened JWS over `hello` with these members in its headers, signed with `signer-rsa`.
pub(crate) fn with_headers(protected: &str, unprotected: &str) -> Vec<u8> {
    let protected = b64url(format!("{{{protected}}}").as_bytes());
    let payload = b64url(b"hello");
    let value = common::sign_rsa_sha256(format!("{protected}.{payload}").as_bytes());
    format!(
        r#"{{"payload":"{payload}","protected":"{protected}","header":{{{unprotected}}},"signature":"{}"}}"#,
        b64url(&value)
    )
    .into_bytes()
}

pub(crate) fn validate(jws: &[u8], context: &Context<'_>) -> SignatureReport {
    let report = Jws::open(jws).unwrap().validate(context);
    let [signature] = report.signatures() else {
        panic!("one signature expected")
    };
    signature.clone()
}

/// The findings of a signature, but the chain that is never found.
pub(crate) fn kinds(report: &SignatureReport) -> Vec<FindingKind> {
    let (chain, others): (Vec<_>, Vec<_>) = report
        .findings()
        .iter()
        .map(|finding| finding.kind().clone())
        .partition(|kind| *kind == FindingKind::NoCertificateChainFound);
    assert_eq!(chain.len(), 1, "one missing chain expected");
    others
}

pub(crate) fn findings(jws: &[u8]) -> Vec<FindingKind> {
    kinds(&validate(jws, &Context::new(NOW)))
}

/// The JWS with another value for its first signature.
fn with_value(jws: &[u8], value: &[u8]) -> Vec<u8> {
    let opened = Jws::open(jws).unwrap();
    let old = b64url(opened.signatures()[0].signature_value());
    common::replace(jws, old.as_bytes(), b64url(value).as_bytes())
}

/// What a value that does not verify gives.
fn not_verified() -> [FindingKind; 2] {
    let object = SignedObject::SigningInput;
    [
        FindingKind::HashFailure { object },
        FindingKind::SigCryptoFailure,
    ]
}

fn not_found(uri: &str) -> FindingKind {
    let uri = uri.to_owned();
    FindingKind::SignedDataNotFound {
        object: SignedObject::Reference { uri },
    }
}

fn content_not_found() -> FindingKind {
    FindingKind::SignedDataNotFound {
        object: SignedObject::Content,
    }
}

pub(crate) fn unsupported(material: Material, algorithm: &str) -> FindingKind {
    FindingKind::UnsupportedAlgorithm {
        material,
        algorithm: algorithm.to_owned(),
    }
}

#[test]
fn a_correct_signature_of_every_algorithm_only_lacks_its_chain() {
    use DigestAlgorithm::{Sha256, Sha384, Sha512};
    use SignatureAlgorithm::{Ecdsa, RsaPkcs1v15, RsaPss};
    for (signer, algorithm) in [
        ("signer-rsa", RsaPkcs1v15(Sha256)),
        ("signer-rsa", RsaPkcs1v15(Sha384)),
        ("signer-rsa", RsaPkcs1v15(Sha512)),
        ("signer-rsa", RsaPss(Sha256)),
        ("signer-rsa", RsaPss(Sha384)),
        ("signer-rsa", RsaPss(Sha512)),
        ("signer-ecdsa", Ecdsa(Sha256)),
        ("signer-ecdsa-p384", Ecdsa(Sha384)),
        ("signer-ecdsa-p521", Ecdsa(Sha512)),
    ] {
        for serialization in SERIALIZATIONS {
            let payload = Payload::Attached(b"hello");
            let jws = sign_with(payload, serialization, signer, algorithm, &Options::default());
            let report = validate(&jws, &Context::new(NOW));
            let [finding] = report.findings() else {
                panic!("{signer}, {algorithm}: {:?}", report.findings())
            };
            assert_eq!(finding.kind(), &FindingKind::NoCertificateChainFound);
            assert_eq!(finding.judged_at(), JudgedAt::Now(NOW));

            let tampered = common::replace(&jws, b64url(b"hello").as_bytes(), b"amVsbG8");
            assert_eq!(findings(&tampered), not_verified(), "{signer}, {algorithm}");
        }
    }
}

#[test]
fn a_summary_gives_what_the_signature_says_without_validating() {
    let jws = with_value(&sign(Payload::Attached(b"hello")), &[1; 384]);
    let summary = Jws::open(&jws).unwrap().signatures()[0].summary();
    let expected = common::certificate("signer-rsa");
    assert_eq!(summary.signing_certificate(), Some(&expected));
    assert_eq!(summary.claimed_signing_time(), Some(NOW));
    assert!(matches!(
        summary.algorithm(),
        ReadAlgorithm::RsaPkcs1v15 {
            key_size: Some(3072),
            ..
        }
    ));
    assert_eq!(validate(&jws, &Context::new(NOW)).summary(), &summary);
}

#[test]
fn a_changed_protected_header_is_a_failure_of_the_signing_input() {
    let jws = sign(Payload::Attached(b"hello"));
    let header = Jws::open(&jws).unwrap().signatures()[0].protected_header().to_vec();
    let changed = common::replace(&header, b"1792584000", b"1792584001");
    let tampered = common::replace(&jws, b64url(&header).as_bytes(), b64url(&changed).as_bytes());
    assert_eq!(findings(&tampered), not_verified());
}

#[test]
fn a_value_of_the_wrong_shape_does_not_verify() {
    let payload = Payload::Attached(b"hello");
    let flattened = Serialization::Flattened;
    let ecdsa = sign_with(payload, flattened, "signer-ecdsa", ES256, &Options::default());
    let value = Jws::open(&ecdsa).unwrap().signatures()[0].signature_value().to_vec();
    let padded = [&[0][..], &value[..32], &[0], &value[32..]].concat();
    for (jws, values) in [
        (&sign(payload), vec![vec![], vec![0; 384], vec![0xff; 384], vec![1; 3]]),
        (&ecdsa, vec![vec![], vec![0; 64], vec![0xff; 64], vec![1; 3], padded]),
    ] {
        for value in values {
            assert_eq!(findings(&with_value(jws, &value)), not_verified());
        }
    }
}

#[test]
fn a_detached_signature_needs_its_content() {
    for unencoded in [false, true] {
        let options = if unencoded { Options::default().unencoded_payload() } else { Options::default() };
        for serialization in SERIALIZATIONS {
            let payload = Payload::Detached(b"hello");
            let jws = sign_with(payload, serialization, "signer-rsa", RS256, &options);
            let [missing] = &findings(&jws)[..] else {
                panic!("one finding expected")
            };
            assert_eq!(missing, &content_not_found());
            assert_eq!(missing.sub_indication(), Some(SubIndication::SignedDataNotFound));
            let context = Context::new(NOW).detached_content(b"hello");
            assert_eq!(kinds(&validate(&jws, &context)), []);
            let context = Context::new(NOW).detached_content(b"jello");
            assert_eq!(kinds(&validate(&jws, &context)), not_verified());
        }
    }
}

#[test]
fn an_attached_payload_is_judged_instead_of_a_detached_content() {
    let jws = sign(Payload::Attached(b"hello"));
    let context = Context::new(NOW).detached_content(b"other");
    assert_eq!(kinds(&validate(&jws, &context)), []);
}

fn referenced(mechanism: Mechanism, references: &[Reference<'_>]) -> Vec<u8> {
    sign(Payload::References {
        mechanism,
        references,
    })
}

#[test]
fn each_document_of_a_sig_d_is_found_by_its_uri() {
    let (a, b) = (Reference::new("a", b"hello"), Reference::new("b", b"world"));
    for mechanism in [Mechanism::ObjectIdByUri, Mechanism::ObjectIdByUriHash] {
        let jws = referenced(mechanism, &[a, b]);
        assert_eq!(findings(&jws), [not_found("a"), not_found("b")]);
        // Two documents: one content is neither.
        let context = Context::new(NOW).detached_content(b"hello");
        assert_eq!(kinds(&validate(&jws, &context)), [not_found("a"), not_found("b")]);
        let references = [b, a];
        let context = Context::new(NOW).detached_references(&references);
        assert_eq!(kinds(&validate(&jws, &context)), []);
        let context = Context::new(NOW).detached_references(&references[1..]);
        assert_eq!(kinds(&validate(&jws, &context)), [not_found("b")]);
    }
}

#[test]
fn a_changed_document_of_a_sig_d_is_named_when_it_has_its_own_hash() {
    let (a, b) = (Reference::new("a", b"hello"), Reference::new("b", b"world"));
    let changed = [a, Reference::new("b", b"other")];
    let context = Context::new(NOW).detached_references(&changed);
    let by_uri = referenced(Mechanism::ObjectIdByUri, &[a, b]);
    assert_eq!(kinds(&validate(&by_uri, &context)), not_verified());
    let by_hash = referenced(Mechanism::ObjectIdByUriHash, &[a, b]);
    let object = SignedObject::Reference {
        uri: "b".to_owned(),
    };
    assert_eq!(
        kinds(&validate(&by_hash, &context)),
        [FindingKind::HashFailure { object }]
    );
}

#[test]
fn the_one_document_of_a_sig_d_may_be_the_detached_content() {
    for mechanism in [Mechanism::ObjectIdByUri, Mechanism::ObjectIdByUriHash] {
        let jws = referenced(mechanism, &[Reference::new("a", b"hello")]);
        let context = Context::new(NOW).detached_content(b"hello");
        assert_eq!(kinds(&validate(&jws, &context)), []);
        let context = Context::new(NOW).detached_content(b"jello");
        assert_ne!(kinds(&validate(&jws, &context)), []);
    }
}

#[test]
fn a_payload_added_to_a_sig_d_does_not_verify() {
    for mechanism in [Mechanism::ObjectIdByUri, Mechanism::ObjectIdByUriHash] {
        let references = [Reference::new("a", b"hello")];
        let jws = referenced(mechanism, &references);
        let jws = [br#"{"payload":"b3RoZXI","#, &jws[1..]].concat();
        let context = Context::new(NOW).detached_references(&references);
        let found = kinds(&validate(&jws, &context));
        assert!(found.ends_with(&not_verified()), "{found:?}");
    }
}

fn base() -> String {
    format!(r#""alg":"RS256","iat":{TIME},{}"#, certificate_members("signer-rsa"))
}

#[test]
fn the_documents_of_a_sig_d_beside_a_payload_or_unreadable_are_not_found() {
    let by_uri = r#"{"mId":"http://uri.etsi.org/19182/ObjectIdByURI","pars":["a"]}"#;
    let hash_without_method =
        r#"{"mId":"http://uri.etsi.org/19182/ObjectIdByURIHash","pars":["a"],"hashV":["AA"]}"#;
    for (sig_d, expected) in [
        (by_uri, not_found("a")),
        (hash_without_method, content_not_found()),
        (r#"{"mId":"urn:other","pars":["a"]}"#, content_not_found()),
    ] {
        let jws = with_headers(&format!(r#"{},"sigD":{sig_d},"crit":["sigD"]"#, base()), "");
        let references = [Reference::new("a", b"hello")];
        let context = Context::new(NOW).detached_references(&references);
        assert_eq!(kinds(&validate(&jws, &context)), [expected], "{sig_d}");
    }
}

#[test]
fn a_hash_method_rades_does_not_compute_is_unsupported() {
    let sig_d = r#"{"mId":"http://uri.etsi.org/19182/ObjectIdByURIHash","pars":["a"],"hashM":"S1","hashV":["AA"]}"#;
    let jws = with_headers(&format!(r#"{},"sigD":{sig_d},"crit":["sigD"]"#, base()), "");
    let context = Context::new(NOW).detached_content(b"hello");
    assert_eq!(
        kinds(&validate(&jws, &context)),
        [unsupported(Material::MessageDigest, "S1")]
    );
}

#[test]
fn http_headers_are_verified_over_the_content_the_consumer_builds() {
    let sig_d = r#"{"mId":"http://uri.etsi.org/19182/HttpHeaders","pars":["digest"]}"#;
    let header = format!(
        r#"{{{},"b64":false,"sigD":{sig_d},"crit":["b64","sigD"]}}"#,
        base()
    );
    let protected = b64url(header.as_bytes());
    let value = common::sign_rsa_sha256(format!("{protected}.digest: x").as_bytes());
    let jws = format!(r#"{{"protected":"{protected}","signature":"{}"}}"#, b64url(&value));
    assert_eq!(findings(jws.as_bytes()), [content_not_found()]);
    let context = Context::new(NOW).detached_content(b"digest: x");
    assert_eq!(kinds(&validate(jws.as_bytes(), &context)), []);
}

#[test]
fn an_algorithm_rades_does_not_compute_is_unsupported() {
    let members = certificate_members("signer-rsa");
    for (alg, name) in [
        (r#""alg":"ES256K","#, "ES256K"),
        (r#""alg":"none","#, "none"),
        ("", ""),
    ] {
        let jws = with_headers(&format!(r#"{alg}"iat":{TIME},{members}"#), "");
        assert_eq!(findings(&jws), [unsupported(Material::SignatureValue, name)]);
        let report = validate(&jws, &Context::new(NOW));
        let expected = ReadAlgorithm::Unsupported(name.to_owned());
        assert_eq!(report.summary().algorithm(), &expected);
    }
}

#[test]
fn an_algorithm_for_another_type_of_key_does_not_verify() {
    let members = certificate_members("signer-rsa");
    let jws = with_headers(&format!(r#""alg":"ES256","iat":{TIME},{members}"#), "");
    assert_eq!(findings(&jws), not_verified());
}

#[test]
fn a_weak_key_is_judged_as_in_cms() {
    let jws = sign_with(
        Payload::Attached(b"hello"),
        Serialization::Compact,
        "signer-rsa-1024",
        RS256,
        &Options::default(),
    );
    assert!(matches!(
        &findings(&jws)[..],
        [FindingKind::WeakAlgorithm {
            material: Material::SignatureValue,
            key_size: Some(1024),
            ..
        }]
    ));
}

#[test]
fn the_claimed_signing_time_is_a_signed_iat_or_sig_t() {
    let members = certificate_members("signer-rsa");
    let signed = |time: &str, unprotected: &str| {
        with_headers(&format!(r#""alg":"RS256",{members}{time}"#), unprotected)
    };
    let sig_t = signed(r#","sigT":"2026-10-21T12:00:00Z""#, "");
    let report = validate(&sig_t, &Context::new(NOW));
    assert_eq!(kinds(&report), []);
    assert_eq!(report.summary().claimed_signing_time(), Some(NOW));

    let untimed = [FindingKind::NoClaimedSigningTime];
    assert_eq!(findings(&signed("", "")), untimed);
    let unsigned = signed("", &format!(r#""iat":{TIME}"#));
    assert_eq!(findings(&unsigned), untimed);

    let before = validate(&signed(r#","iat":86400"#, ""), &Context::new(NOW));
    let claimed = JudgedAt::ClaimedSigningTime(Duration::from_secs(86_400));
    assert!(before.findings().iter().any(|finding| {
        *finding.kind() == FindingKind::ClaimedSigningTimeOutsideCertificate
            && finding.judged_at() == claimed
    }));
}

fn countersign(jws: &[u8], target: SignerPath) -> Vec<u8> {
    let pending = Jws::open(jws)
        .unwrap()
        .countersign(
            &[target],
            &common::certificate("signer-ecdsa"),
            ES256,
            SigningTime::from_unix_seconds(TIME).unwrap(),
            &Options::default(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

#[test]
fn a_countersignature_is_judged_apart_over_the_value_it_covers() {
    let first = SignerPath::signer(0);
    let jws = countersign(&sign(Payload::Attached(b"hello")), first.clone());
    let jws = countersign(&jws, first.countersignature(0));
    let report = validate(&jws, &Context::new(NOW));
    let [child] = report.countersignatures() else {
        panic!("one countersignature expected")
    };
    let [grandchild] = child.countersignatures() else {
        panic!("one nested countersignature expected")
    };
    for node in [&report, child, grandchild] {
        assert_eq!(kinds(node), []);
    }
    assert_eq!(
        child.summary().signing_certificate(),
        Some(&common::certificate("signer-ecdsa"))
    );

    let report = validate(&with_value(&jws, &[1; 384]), &Context::new(NOW));
    let child = &report.countersignatures()[0];
    assert_eq!(kinds(&report), not_verified());
    assert_eq!(kinds(child), not_verified());
    assert_eq!(kinds(&child.countersignatures()[0]), []);
}

#[test]
fn a_payload_inside_a_countersignature_is_not_what_it_covers() {
    let other = sign(Payload::Attached(b"other"));
    let component = format!(r#"{{"cSig":{}}}"#, String::from_utf8(other).unwrap());
    let jws = with_headers(&base(), &format!(r#""etsiU":["{}"]"#, b64url(component.as_bytes())));
    let report = validate(&jws, &Context::new(NOW));
    assert_eq!(kinds(&report), []);
    assert_eq!(kinds(&report.countersignatures()[0]), not_verified());
}

#[test]
fn a_jws_without_signatures_has_an_empty_report() {
    let jws = Jws::open(br#"{"payload":"aGVsbG8","signatures":[]}"#).unwrap();
    assert_eq!(jws.payload(), Some(&b"hello"[..]));
    assert_eq!(jws.signatures(), []);
    assert_eq!(jws.validate(&Context::new(NOW)).signatures(), []);
    let time = SigningTime::from_unix_seconds(TIME).unwrap();
    let certificate = common::certificate("signer-rsa");
    let co_signed = jws.co_sign(&[], &certificate, RS256, time, &Options::default());
    assert!(co_signed.is_err());
    let targets = [SignerPath::signer(0)];
    let countersigned = jws.countersign(&targets, &certificate, RS256, time, &Options::default());
    assert!(countersigned.is_err());
}
