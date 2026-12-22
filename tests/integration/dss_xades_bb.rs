//! XAdES B-B golden vectors; `oracles/dss` validates them and signs the same cases to compare.

use crate::common;

use rades::xades::{self, Canonicalization, Document, EnvelopedForm, Options};
use rades::{
    CommitmentType, CommitmentTypeIndication, DataToSign, DigestAlgorithm, ExplicitPolicy,
    OtherCommitmentType, PolicyHashAlgorithm, PolicyIdentifier, SignatureAlgorithm, SignatureValue,
    SignerAttributesV2, SignerLocation, SigningTime,
};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const DIGESTS: [(DigestAlgorithm, &str); 6] = [
    (DigestAlgorithm::Sha256, "sha256"),
    (DigestAlgorithm::Sha384, "sha384"),
    (DigestAlgorithm::Sha512, "sha512"),
    (DigestAlgorithm::Sha3_256, "sha3-256"),
    (DigestAlgorithm::Sha3_384, "sha3-384"),
    (DigestAlgorithm::Sha3_512, "sha3-512"),
];

type Scheme = fn(DigestAlgorithm) -> SignatureAlgorithm;

fn value(algorithm: SignatureAlgorithm, data: &DataToSign) -> SignatureValue {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15(_) => common::sign_rsa_pkcs1("signer-rsa", data),
        SignatureAlgorithm::RsaPss(_) => common::sign_rsa_pss("signer-rsa", data),
        _ => common::sign_ecdsa("signer-ecdsa", data),
    }
}

fn enveloping(
    name: &str,
    content: &[u8],
    mime_type: &str,
    algorithm: SignatureAlgorithm,
    options: &Options,
) -> Vec<u8> {
    let signer = match algorithm {
        SignatureAlgorithm::Ecdsa(_) => "signer-ecdsa",
        _ => "signer-rsa",
    };
    let pending = xades::sign_enveloping(
        content,
        mime_type,
        &common::certificate(signer),
        algorithm,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        options,
    )
    .unwrap();
    let value = value(algorithm, &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &signature);
    signature
}

fn hello() -> Vec<u8> {
    common::read("xades/hello.txt")
}

#[test]
fn each_algorithm_matches_its_golden_vector() {
    let schemes: [(&str, Scheme); 3] = [
        ("rsa", SignatureAlgorithm::RsaPkcs1v15),
        ("pss", SignatureAlgorithm::RsaPss),
        ("ecdsa", SignatureAlgorithm::Ecdsa),
    ];
    for (scheme, algorithm) in schemes {
        for (digest, name) in DIGESTS {
            if scheme == "rsa" && name.starts_with("sha3-") {
                continue;
            }
            let name = format!("enveloping-{scheme}-{name}");
            enveloping(
                &name,
                &hello(),
                "text/plain",
                algorithm(digest),
                &Options::default(),
            );
        }
    }
}

#[test]
fn binary_content_matches_its_golden_vector() {
    let content: Vec<u8> = (0..=255).collect();
    enveloping(
        "enveloping-binary",
        &content,
        "application/octet-stream",
        RSA_SHA256,
        &Options::default(),
    );
}

#[test]
fn each_signature_canonicalization_matches_its_golden_vector() {
    for (c14n, name) in [
        (Canonicalization::Inclusive10, "c14n10"),
        (Canonicalization::Inclusive11, "c14n11"),
    ] {
        let options = Options::default().signature_canonicalization(c14n);
        enveloping(
            &format!("enveloping-{name}"),
            &hello(),
            "text/plain",
            RSA_SHA256,
            &options,
        );
    }
}

#[test]
fn tampered_copies_match_their_golden_vectors() {
    let signature = enveloping(
        "enveloping-rsa-sha256",
        &hello(),
        "text/plain",
        RSA_SHA256,
        &Options::default(),
    );
    // "Hello" becomes "Jello" in the base64 of the content.
    let content = common::replace(&signature, b">SGVsbG8s", b">SmVsbG8s");
    common::assert_golden("xades/enveloping-tampered-content.xml", &content);
    let properties = common::replace(&signature, b"T12:00:00Z<", b"T13:00:00Z<");
    common::assert_golden("xades/enveloping-tampered-properties.xml", &properties);
}

fn find(bytes: &[u8], needle: &[u8]) -> usize {
    bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap()
}

fn binary() -> Vec<u8> {
    common::read("xades/data.bin")
}

fn finish(name: &str, pending: xades::PendingSignature) -> Vec<u8> {
    let value = value(RSA_SHA256, &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    common::assert_golden(&format!("xades/{name}.xml"), &signature);
    signature
}

fn detached(name: &str, references: &[xades::Detached]) -> Vec<u8> {
    let pending = xades::sign_detached(
        references,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    finish(name, pending)
}

#[test]
fn detached_over_bytes_matches_its_golden_vector() {
    let content = hello();
    detached(
        "detached-bytes",
        &[xades::Detached::from_bytes(
            "hello.txt",
            "text/plain",
            &content,
        )],
    );
}

#[test]
fn detached_over_a_digest_matches_its_golden_vector() {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(hello());
    detached(
        "detached-digest",
        &[xades::Detached::from_digest(
            "hello.txt",
            "text/plain",
            &digest,
        )],
    );
}

#[test]
fn several_detached_references_match_their_golden_vector() {
    let (text, bytes) = (hello(), binary());
    detached(
        "detached-two",
        &[
            xades::Detached::from_bytes("hello.txt", "text/plain", &text),
            xades::Detached::from_bytes("data.bin", "application/octet-stream", &bytes),
        ],
    );
}

#[test]
fn several_enveloped_objects_match_their_golden_vector() {
    let (text, bytes) = (hello(), binary());
    let pending = xades::sign_enveloping_all(
        &[
            xades::Object::new("text/plain", &text),
            xades::Object::new("application/octet-stream", &bytes),
        ],
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    finish("enveloping-two", pending);
}

#[test]
fn tampered_detached_copies_match_their_golden_vectors() {
    let content = hello();
    let signature = detached(
        "detached-bytes",
        &[xades::Detached::from_bytes(
            "hello.txt",
            "text/plain",
            &content,
        )],
    );
    // The reference's digest stops being the content's.
    let mut digest = signature.clone();
    let at = find(&digest, b"URI=\"hello.txt\"");
    let at = at + find(&digest[at..], b"<ds:DigestValue>") + "<ds:DigestValue>".len();
    digest[at] = if digest[at] == b'A' { b'B' } else { b'A' };
    common::assert_golden("xades/detached-tampered-digest.xml", &digest);
    let properties = common::replace(&signature, b"T12:00:00Z<", b"T13:00:00Z<");
    common::assert_golden("xades/detached-tampered-properties.xml", &properties);
}

fn place_and_roles() -> Options {
    Options::default()
        .production_place(
            SignerLocation::new()
                .country("ES")
                .locality("Testville")
                .postal_address(["1 Test Street", "Test Province", "00000"]),
        )
        .signer_attributes(SignerAttributesV2::claimed_roles(["supplier", "tester"]))
}

#[test]
fn a_production_place_and_claimed_roles_match_their_golden_vector() {
    let signature = enveloping(
        "enveloping-place-roles",
        &hello(),
        "text/plain",
        RSA_SHA256,
        &place_and_roles(),
    );
    let place = common::replace(&signature, b">Testville<", b">Testvilla<");
    common::assert_golden("xades/enveloping-place-roles-tampered-place.xml", &place);
    let role = common::replace(&signature, b">supplier<", b">suppliez<");
    common::assert_golden("xades/enveloping-place-roles-tampered-role.xml", &role);
}

fn enveloped(name: &str, input: &str, form: EnvelopedForm, options: &Options) -> Vec<u8> {
    let pending = Document::open(&common::read(&format!("xades/{input}")))
        .unwrap()
        .sign_enveloped(
            form,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
            options,
        )
        .unwrap();
    finish(name, pending)
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// An enveloped vector, its input, and a change to its content that a verifier must catch.
type EnvelopedCase = (&'static str, &'static str, EnvelopedForm, Options, Tamper);
type Tamper = (Vec<u8>, Vec<u8>);

fn enveloped_cases() -> Vec<EnvelopedCase> {
    let content = |c14n| Options::default().content_canonicalization(c14n);
    let hello = || (b"Hello".to_vec(), b"Jello".to_vec());
    let alone = EnvelopedForm::Alone;
    let open = EnvelopedForm::Open;
    vec![
        (
            "enveloped-alone",
            "document.xml",
            alone,
            Options::default(),
            hello(),
        ),
        (
            "enveloped-open",
            "document.xml",
            open,
            Options::default(),
            hello(),
        ),
        (
            "enveloped-content-c14n10",
            "document.xml",
            open,
            content(Canonicalization::Inclusive10),
            hello(),
        ),
        (
            "enveloped-content-exclusive",
            "document.xml",
            open,
            content(Canonicalization::Exclusive),
            hello(),
        ),
        (
            "enveloped-utf16",
            "document-utf16.xml",
            open,
            Options::default(),
            (utf16le("Hola"), utf16le("Bola")),
        ),
        (
            "enveloped-latin1",
            "document-latin1.xml",
            alone,
            Options::default(),
            (b"Hola".to_vec(), b"Bola".to_vec()),
        ),
        (
            "enveloped-latin2",
            "document-latin2.xml",
            open,
            Options::default(),
            (b"Hola".to_vec(), b"Bola".to_vec()),
        ),
        (
            "enveloped-latin9",
            "document-latin9.xml",
            open,
            Options::default(),
            (b"Hola".to_vec(), b"Bola".to_vec()),
        ),
        (
            "enveloped-windows1252",
            "document-windows1252.xml",
            open,
            Options::default(),
            (b"Hola".to_vec(), b"Bola".to_vec()),
        ),
        (
            "enveloped-empty-root",
            "empty-root.xml",
            alone,
            Options::default(),
            (b"\"><ds:Signature".to_vec(), b"\">x<ds:Signature".to_vec()),
        ),
        (
            "enveloped-xml-lang",
            "xml-lang.xml",
            open,
            Options::default(),
            (b"\"es\"".to_vec(), b"\"en\"".to_vec()),
        ),
    ]
}

#[test]
fn each_enveloped_case_and_its_tampered_copy_match_their_golden_vectors() {
    for (name, input, form, options, (from, to)) in enveloped_cases() {
        let signature = enveloped(name, input, form, &options);
        let tampered = common::replace(&signature, &from, &to);
        common::assert_golden(&format!("xades/{name}-tampered.xml"), &tampered);
    }
}

#[test]
fn an_enveloped_copy_with_tampered_properties_matches_its_golden_vector() {
    let signature = enveloped(
        "enveloped-alone",
        "document.xml",
        EnvelopedForm::Alone,
        &Options::default(),
    );
    let properties = common::replace(&signature, b"T12:00:00Z<", b"T13:00:00Z<");
    common::assert_golden("xades/enveloped-tampered-properties.xml", &properties);
}

fn six_commitments() -> Options {
    [
        CommitmentType::ProofOfOrigin,
        CommitmentType::ProofOfReceipt,
        CommitmentType::ProofOfDelivery,
        CommitmentType::ProofOfSender,
        CommitmentType::ProofOfApproval,
        CommitmentType::ProofOfCreation,
    ]
    .into_iter()
    .fold(Options::default(), |options, commitment| {
        options.commitment_type(CommitmentTypeIndication::new(commitment))
    })
}

#[test]
fn commitment_types_match_their_golden_vectors() {
    enveloping(
        "enveloping-commitments",
        &hello(),
        "text/plain",
        RSA_SHA256,
        &six_commitments(),
    );
    let other = OtherCommitmentType::from_uri("urn:rades:test:commitment");
    let options = Options::default()
        .commitment_type(CommitmentTypeIndication::new(CommitmentType::Other(other)));
    enveloping(
        "enveloping-commitment-other",
        &hello(),
        "text/plain",
        RSA_SHA256,
        &options,
    );
}

#[test]
fn a_tampered_commitment_matches_its_golden_vector() {
    let signature = enveloping(
        "enveloping-commitments",
        &hello(),
        "text/plain",
        RSA_SHA256,
        &six_commitments(),
    );
    let tampered = common::replace(&signature, b"#ProofOfOrigin<", b"#ProofOfOrigix<");
    common::assert_golden("xades/enveloping-commitments-tampered.xml", &tampered);
}

fn content_time_stamped(
    name: &str,
    objects: &[xades::Object],
    token: &str,
    options: &Options,
) -> Vec<u8> {
    let pending = xades::sign_enveloping_all(
        objects,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        options,
    )
    .unwrap();
    let request = pending
        .content_time_stamp_request(DigestAlgorithm::Sha256, None, &mut common::FixedRng(0x91))
        .unwrap();
    let token = common::tsa::token(token, &request);
    finish(name, pending.content_time_stamp(&token).unwrap())
}

fn manifest(name: &str) -> Vec<u8> {
    let (text, bytes) = (hello(), binary());
    manifest_of(
        name,
        &[
            xades::Detached::from_bytes("hello.txt", "text/plain", &text),
            xades::Detached::from_bytes("data.bin", "application/octet-stream", &bytes),
        ],
    )
}

fn manifest_of(name: &str, members: &[xades::Detached]) -> Vec<u8> {
    let pending = xades::sign_manifest(
        members,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &Options::default(),
    )
    .unwrap();
    finish(name, pending)
}

#[test]
fn content_time_stamps_match_their_golden_vectors() {
    let (text, bytes) = (hello(), binary());
    content_time_stamped(
        "enveloping-content-time-stamp",
        &[xades::Object::new("text/plain", &text)],
        "bt-xades-ct-content",
        &Options::default(),
    );
    content_time_stamped(
        "enveloping-two-content-time-stamp",
        &[
            xades::Object::new("text/plain", &text),
            xades::Object::new("application/octet-stream", &bytes),
        ],
        "bt-xades-ct-two",
        &Options::default(),
    );
    content_time_stamped(
        "enveloping-keyinfo-content-time-stamp",
        &[xades::Object::new("text/plain", &text)],
        "bt-xades-ct-keyinfo",
        &Options::default().sign_key_info(true),
    );
}

#[test]
fn a_tampered_content_time_stamp_matches_its_golden_vector() {
    let text = hello();
    let signature = content_time_stamped(
        "enveloping-content-time-stamp",
        &[xades::Object::new("text/plain", &text)],
        "bt-xades-ct-content",
        &Options::default(),
    );
    let content = common::replace(&signature, b">SGVsbG8s", b">SmVsbG8s");
    common::assert_golden("xades/enveloping-content-time-stamp-tampered.xml", &content);
}

#[test]
fn a_manifest_matches_its_golden_vector() {
    manifest("manifest-two");
}

#[test]
fn tampered_manifest_copies_match_their_golden_vectors() {
    let signature = manifest("manifest-two");
    // A member's digest stops being its content's.
    let mut digest = signature.clone();
    let at = find(&digest, b"URI=\"hello.txt\"");
    let at = at + find(&digest[at..], b"<ds:DigestValue>") + "<ds:DigestValue>".len();
    digest[at] = if digest[at] == b'A' { b'B' } else { b'A' };
    common::assert_golden("xades/manifest-tampered-member.xml", &digest);
    let properties = common::replace(&signature, b"T12:00:00Z<", b"T13:00:00Z<");
    common::assert_golden("xades/manifest-tampered-properties.xml", &properties);
}

#[test]
fn manifests_with_an_altered_or_absent_member_match_their_golden_vectors() {
    let (text, bytes) = (hello(), binary());
    manifest_of(
        "manifest-altered-member",
        &[xades::Detached::from_bytes(
            "hello.txt",
            "text/plain",
            &bytes,
        )],
    );
    manifest_of(
        "manifest-member-not-given",
        &[
            xades::Detached::from_bytes("hello.txt", "text/plain", &text),
            xades::Detached::from_bytes("absent.txt", "text/plain", b"absent"),
        ],
    );
}

fn signed_key_info(c14n: Canonicalization) -> Options {
    Options::default()
        .sign_key_info(true)
        .signature_canonicalization(c14n)
}

#[test]
fn a_signed_key_info_matches_its_golden_vectors() {
    enveloping(
        "enveloping-keyinfo",
        &hello(),
        "text/plain",
        RSA_SHA256,
        &signed_key_info(Canonicalization::Exclusive),
    );
    enveloping(
        "enveloping-keyinfo-c14n10",
        &hello(),
        "text/plain",
        RSA_SHA256,
        &signed_key_info(Canonicalization::Inclusive10),
    );
    let pending = xades::sign_detached(
        &[xades::Detached::from_bytes(
            "hello.txt",
            "text/plain",
            &hello(),
        )],
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        SigningTime::from_unix_seconds(SIGNING_TIME).unwrap(),
        &signed_key_info(Canonicalization::Exclusive),
    )
    .unwrap();
    let value = value(RSA_SHA256, &pending.data_to_sign()[0]);
    let signature = pending.complete(&[value]).unwrap();
    common::assert_golden("xades/detached-keyinfo.xml", &signature);
}

#[test]
fn a_tampered_key_info_matches_its_golden_vector() {
    let signature = enveloping(
        "enveloping-keyinfo",
        &hello(),
        "text/plain",
        RSA_SHA256,
        &signed_key_info(Canonicalization::Exclusive),
    );
    let tampered = common::replace(
        &signature,
        b"<ds:X509Data>",
        b"<ds:KeyName>x</ds:KeyName><ds:X509Data>",
    );
    common::assert_golden("xades/enveloping-keyinfo-tampered.xml", &tampered);
}

/// `FacturaE`'s policy v3.1 has a URI and a SHA-1 hash, and no OID.
fn policy_by_uri() -> ExplicitPolicy {
    ExplicitPolicy::new(
        PolicyIdentifier::Uri(
            "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf"
                .to_owned(),
        ),
        PolicyHashAlgorithm::Sha1,
        vec![
            0x3a, 0x18, 0xb1, 0x97, 0xab, 0xa9, 0x0f, 0xa6, 0xaf, 0xf0, 0xde, 0xe9, 0x12, 0xf0,
            0xc0, 0x06, 0x11, 0x0b, 0xea, 0x13,
        ],
    )
}

#[test]
fn signature_policies_match_their_golden_vectors() {
    let age = Options::default().signature_policy(ExplicitPolicy::age_v1_9());
    let signature = enveloping(
        "enveloping-policy-age",
        &hello(),
        "text/plain",
        RSA_SHA256,
        &age,
    );
    let uri = Options::default().signature_policy(policy_by_uri());
    enveloping(
        "enveloping-policy-uri",
        &hello(),
        "text/plain",
        RSA_SHA256,
        &uri,
    );
    // The first byte of the policy hash changes.
    let tampered = common::replace(&signature, b">G7rou", b">H7rou");
    common::assert_golden("xades/enveloping-policy-tampered.xml", &tampered);
}
