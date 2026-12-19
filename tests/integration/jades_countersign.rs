//! `Jws::countersign` (O-10): a `cSig` over the raw octets of a signature value, appended to its
//! `etsiU` in its mode, every other byte kept.

use crate::common;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rades::cades::SignerPath;
use rades::jades::{self, Encoding, Jws, Options, Payload, Serialization};
use rades::{DigestAlgorithm, SignatureAlgorithm, SignatureValue, SigningTime};

const PAYLOAD: &[u8] = b"Hello, JAdES!\n";
const TIME: u64 = 1_792_584_000;
const RS256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ES256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);

fn b64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn time() -> SigningTime {
    SigningTime::from_unix_seconds(TIME).unwrap()
}

fn first(payload: Payload<'_>, serialization: Serialization) -> Vec<u8> {
    let pending = jades::sign(
        payload,
        serialization,
        &common::certificate("signer-rsa"),
        RS256,
        time(),
        &Options::default(),
    )
    .unwrap();
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

/// The signing inputs of the countersignatures, and the JWS they complete.
fn countersigned(jws: &[u8], targets: &[SignerPath]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let pending = Jws::open(jws)
        .unwrap()
        .countersign(
            targets,
            &common::certificate("signer-ecdsa"),
            ES256,
            time(),
            &Options::default(),
        )
        .unwrap();
    let inputs = pending
        .data_to_sign()
        .iter()
        .map(|data| data.bytes().to_vec())
        .collect();
    let values: Vec<_> = pending
        .data_to_sign()
        .iter()
        .map(|data| common::sign_ecdsa("signer-ecdsa", data))
        .collect();
    (inputs, pending.complete(&values).unwrap())
}

#[test]
fn a_flattened_signature_gains_a_header_with_its_csig() {
    let jws = first(Payload::Attached(PAYLOAD), Serialization::Flattened);
    let opened = Jws::open(&jws).unwrap();
    let value = b64url(opened.signatures()[0].signature_value());
    let (inputs, countersigned) = countersigned(&jws, &[SignerPath::signer(0)]);
    let reopened = Jws::open(&countersigned).unwrap();
    let signature = &reopened.signatures()[0];
    let [countersignature] = signature.countersignatures() else {
        panic!("not one countersignature");
    };
    let protected = b64url(countersignature.protected_header());
    let csig = format!(
        r#"{{"protected":"{protected}","signature":"{}"}}"#,
        b64url(countersignature.signature_value())
    );
    let element = b64url(format!(r#"{{"cSig":{csig}}}"#).as_bytes());
    let text = String::from_utf8(jws).unwrap();
    assert_eq!(
        String::from_utf8(countersigned).unwrap(),
        format!(
            r#"{},"header":{{"etsiU":["{element}"]}}}}"#,
            &text[..text.len() - 1]
        )
    );
    assert_eq!(inputs, [format!("{protected}.{value}").into_bytes()]);
    assert_eq!(countersignature.alg(), Some("ES256"));
    assert_eq!(signature.components()[0].encoding(), Encoding::Base64Url);
    assert_eq!(countersignature.defects(), []);
    assert_eq!(countersignature.countersignatures(), []);
}

/// The JWS with `"header":{header}` in its one signature, a flattened one.
fn with_header(jws: &[u8], header: &str) -> String {
    let text = String::from_utf8(jws.to_vec()).unwrap();
    format!("{},\"header\":{header}}}", &text[..text.len() - 1])
}

/// The `cSig` component last appended to the signature at `path`, as rades writes it.
fn csig(jws: &[u8], path: &[usize]) -> String {
    let opened = Jws::open(jws).unwrap();
    let mut signature = &opened.signatures()[path[0]];
    for &position in &path[1..] {
        signature = &signature.countersignatures()[position];
    }
    let last = signature.countersignatures().last().unwrap();
    format!(
        r#"{{"cSig":{{"protected":"{}","signature":"{}"}}}}"#,
        b64url(last.protected_header()),
        b64url(last.signature_value())
    )
}

#[test]
fn a_compact_jws_becomes_flattened_with_its_parts_kept() {
    for payload in [Payload::Attached(PAYLOAD), Payload::Detached(PAYLOAD)] {
        let jws = first(payload, Serialization::Compact);
        let text = String::from_utf8(jws.clone()).unwrap();
        let [protected, carried, signature] = text.split('.').collect::<Vec<_>>()[..] else {
            panic!("not compact");
        };
        let (_, countersigned) = countersigned(&jws, &[SignerPath::signer(0)]);
        let payload = if carried.is_empty() {
            String::new()
        } else {
            format!(r#""payload":"{carried}","#)
        };
        let element = b64url(csig(&countersigned, &[0]).as_bytes());
        assert_eq!(
            String::from_utf8(countersigned.clone()).unwrap(),
            format!(
                r#"{{{payload}"protected":"{protected}","header":{{"etsiU":["{element}"]}},"signature":"{signature}"}}"#
            )
        );
        let opened = Jws::open(&countersigned).unwrap();
        assert_eq!(opened.serialization(), Serialization::Flattened);
        assert_eq!(opened.payload(), Jws::open(&jws).unwrap().payload());
    }
}

#[test]
fn an_unprotected_header_without_etsiu_gains_it_last() {
    let jws = first(Payload::Attached(PAYLOAD), Serialization::Flattened);
    for (header, grown) in [
        ("{ }", "{ \"etsiU\":"),
        (r#"{"x-a" : 1 }"#, r#"{"x-a" : 1 ,"etsiU":"#),
    ] {
        let foreign = with_header(&jws, header);
        let (_, countersigned) = countersigned(foreign.as_bytes(), &[SignerPath::signer(0)]);
        let element = b64url(csig(&countersigned, &[0]).as_bytes());
        assert_eq!(
            String::from_utf8(countersigned).unwrap(),
            foreign.replacen(header, &format!(r#"{grown}["{element}"]}}"#), 1)
        );
    }
}

#[test]
fn etsiu_grows_by_one_element_in_its_mode() {
    let jws = first(Payload::Attached(PAYLOAD), Serialization::Flattened);
    let (_, once) = countersigned(&jws, &[SignerPath::signer(0)]);
    let (_, twice) = countersigned(&once, &[SignerPath::signer(0)]);
    let element = b64url(csig(&twice, &[0]).as_bytes());
    let once = String::from_utf8(once).unwrap();
    let at = once.rfind("\"]}").unwrap() + 1;
    assert_eq!(
        String::from_utf8(twice.clone()).unwrap(),
        format!("{},\"{element}\"{}", &once[..at], &once[at..])
    );
    assert_eq!(
        Jws::open(&twice).unwrap().signatures()[0]
            .countersignatures()
            .len(),
        2
    );
    let clear = with_header(&jws, r#"{"etsiU":[ {"x-a":[1]} ]}"#);
    let (_, countersigned) = countersigned(clear.as_bytes(), &[SignerPath::signer(0)]);
    let component = csig(&countersigned, &[0]);
    assert_eq!(
        String::from_utf8(countersigned.clone()).unwrap(),
        clear.replacen(
            r#"{"x-a":[1]} ]"#,
            &format!(r#"{{"x-a":[1]}} ,{component}]"#),
            1
        )
    );
    let opened = Jws::open(&countersigned).unwrap();
    let components = opened.signatures()[0].components();
    assert_eq!(components[1].encoding(), Encoding::Clear);
    assert_eq!(components[1].name(), Some("cSig"));
}

/// A general JWS of two signatures, RS256 then ES256.
fn two_signatures() -> Vec<u8> {
    let jws = first(Payload::Attached(PAYLOAD), Serialization::General);
    let pending = Jws::open(&jws)
        .unwrap()
        .co_sign(
            &[],
            &common::certificate("signer-ecdsa"),
            ES256,
            time(),
            &Options::default(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

#[test]
fn several_signatures_are_countersigned_in_one_call_in_the_order_given() {
    let jws = two_signatures();
    let opened = Jws::open(&jws).unwrap();
    let pending = opened
        .countersign(
            &[SignerPath::signer(1), SignerPath::signer(0)],
            &common::certificate("signer-rsa"),
            RS256,
            time(),
            &Options::default(),
        )
        .unwrap();
    let raw: Vec<_> = pending
        .data_to_sign()
        .iter()
        .map(|data| common::sign_rsa_pkcs1_bytes("signer-rsa", data))
        .collect();
    let values: Vec<_> = raw.iter().map(|v| SignatureValue::new(v.clone())).collect();
    let inputs = pending.data_to_sign().to_vec();
    let countersigned = pending.complete(&values).unwrap();
    let reopened = Jws::open(&countersigned).unwrap();
    for ((input, value), position) in inputs.iter().zip(&raw).zip([1, 0]) {
        let signed = b64url(opened.signatures()[position].signature_value());
        let [countersignature] = reopened.signatures()[position].countersignatures() else {
            panic!("not one countersignature");
        };
        let protected = b64url(countersignature.protected_header());
        assert_eq!(input.bytes(), format!("{protected}.{signed}").as_bytes());
        assert_eq!(countersignature.signature_value(), value);
    }
    let text = String::from_utf8(jws).unwrap();
    let header = |path: usize| {
        let element = b64url(csig(&countersigned, &[path]).as_bytes());
        format!(r#","header":{{"etsiU":["{element}"]}}"#)
    };
    let middle = text.find("},{").unwrap();
    let end = text.rfind("}]").unwrap();
    assert_eq!(
        String::from_utf8(countersigned.clone()).unwrap(),
        format!(
            "{}{}{}{}{}",
            &text[..middle],
            header(0),
            &text[middle..end],
            header(1),
            &text[end..]
        )
    );
}

#[test]
fn a_countersignature_is_countersigned_and_its_component_written_again() {
    let jws = first(Payload::Attached(PAYLOAD), Serialization::Flattened);
    let (_, once) = countersigned(&jws, &[SignerPath::signer(0)]);
    let nested = SignerPath::signer(0).countersignature(0);
    let (inputs, twice) = countersigned(&once, std::slice::from_ref(&nested));
    let opened = Jws::open(&twice).unwrap();
    let inner = &opened.signatures()[0].countersignatures()[0];
    let [innermost] = inner.countersignatures() else {
        panic!("not one countersignature of the countersignature");
    };
    let value = b64url(inner.signature_value());
    let protected = b64url(innermost.protected_header());
    assert_eq!(inputs, [format!("{protected}.{value}").into_bytes()]);
    let component = format!(
        r#"{{"cSig":{{"protected":"{}","signature":"{value}","header":{{"etsiU":["{}"]}}}}}}"#,
        b64url(inner.protected_header()),
        b64url(csig(&twice, &[0, 0]).as_bytes())
    );
    let once = String::from_utf8(once).unwrap();
    let old = b64url(csig(once.as_bytes(), &[0]).as_bytes());
    assert_eq!(
        String::from_utf8(twice.clone()).unwrap(),
        once.replacen(&old, &b64url(component.as_bytes()), 1)
    );
    let (_, both) = countersigned(&once.into_bytes(), &[nested, SignerPath::signer(0)]);
    let opened = Jws::open(&both).unwrap();
    let signature = &opened.signatures()[0];
    assert_eq!(signature.countersignatures().len(), 2);
    assert_eq!(
        signature.countersignatures()[0].countersignatures().len(),
        1
    );
}

#[test]
fn the_second_countersignature_is_the_one_countersigned() {
    let jws = first(Payload::Attached(PAYLOAD), Serialization::Flattened);
    let (_, once) = countersigned(&jws, &[SignerPath::signer(0)]);
    let (_, twice) = countersigned(&once, &[SignerPath::signer(0)]);
    let (_, nested) = countersigned(&twice, &[SignerPath::signer(0).countersignature(1)]);
    let opened = Jws::open(&nested).unwrap();
    let [first, second] = opened.signatures()[0].countersignatures() else {
        panic!("not two countersignatures");
    };
    assert_eq!(first.countersignatures().len(), 0);
    assert_eq!(second.countersignatures().len(), 1);
}

#[test]
fn a_clear_countersignature_is_countersigned_in_clear() {
    let jws = first(Payload::Attached(PAYLOAD), Serialization::Flattened);
    let clear = with_header(&jws, r#"{"etsiU":[{"x-a":1}]}"#);
    let (_, once) = countersigned(clear.as_bytes(), &[SignerPath::signer(0)]);
    let (_, twice) = countersigned(&once, &[SignerPath::signer(0).countersignature(0)]);
    let opened = Jws::open(&twice).unwrap();
    let inner = &opened.signatures()[0].countersignatures()[0];
    let element = b64url(csig(&twice, &[0, 0]).as_bytes());
    let old = csig(&once, &[0]);
    let new = format!(
        "{},\"header\":{{\"etsiU\":[\"{element}\"]}}}}}}",
        &old[..old.len() - 2]
    );
    assert_eq!(
        String::from_utf8(twice.clone()).unwrap(),
        String::from_utf8(once).unwrap().replacen(&old, &new, 1)
    );
    assert_eq!(inner.countersignatures().len(), 1);
}

#[test]
fn a_compact_csig_of_dss_becomes_flattened_to_be_countersigned() {
    let jws = common::read("jades/dss-general-rsa-countersign.json");
    let opened = Jws::open(&jws).unwrap();
    let inner = &opened.signatures()[0].countersignatures()[0];
    let (_, countersigned) = countersigned(&jws, &[SignerPath::signer(0).countersignature(0)]);
    let reopened = Jws::open(&countersigned).unwrap();
    let rewritten = &reopened.signatures()[0].countersignatures()[0];
    assert_eq!(rewritten.protected_header(), inner.protected_header());
    assert_eq!(rewritten.signature_value(), inner.signature_value());
    assert_eq!(rewritten.countersignatures().len(), 1);
    assert_eq!(reopened.payload(), opened.payload());
}

#[test]
fn a_countersignature_carries_its_own_policy_store() {
    use rades::{
        DocSpecification, ExplicitPolicy, PolicyDocument, PolicyHashAlgorithm, SignaturePolicyStore,
    };
    use sha2::Digest as _;
    let document = b"rades JAdES signature policy\n";
    let policy = ExplicitPolicy::new(
        "1.2.3.4.5.6"
            .parse::<der::asn1::ObjectIdentifier>()
            .unwrap(),
        PolicyHashAlgorithm::Digest(DigestAlgorithm::Sha256),
        sha2::Sha256::digest(document).to_vec(),
    );
    let store = SignaturePolicyStore::new(
        DocSpecification::Uri("https://example.test/spec".to_owned()),
        PolicyDocument::Encoded(document.to_vec()),
    );
    let options = Options::default()
        .signature_policy(policy.clone())
        .signature_policy_store(store.clone());
    let jws = first(Payload::Attached(PAYLOAD), Serialization::Flattened);
    let pending = Jws::open(&jws)
        .unwrap()
        .countersign(
            &[SignerPath::signer(0)],
            &common::certificate("signer-ecdsa"),
            ES256,
            time(),
            &options,
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let countersigned = Jws::open(&pending.complete(&[value]).unwrap()).unwrap();
    let [countersignature] = countersigned.signatures()[0].countersignatures() else {
        panic!("not one countersignature");
    };
    assert_eq!(countersignature.signature_policy(), Some(policy));
    assert_eq!(countersignature.signature_policy_store(), Some(store));
    assert_eq!(countersignature.components()[0].name(), Some("sigPSt"));
    assert_eq!(countersignature.defects(), []);
}
