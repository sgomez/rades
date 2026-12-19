//! Reading a JWS in each serialization, with what rades understands of its headers.

mod common;

use common::jades::{VALUE, b64, b64url, compact, entry, flattened, general, protected};
use rades::jades::{ClaimedTime, Encoding, Jws, Mechanism, Serialization};
use rades::{DigestAlgorithm, SignatureAlgorithm};
use sha2::Digest as _;

#[test]
fn a_compact_jws_gives_its_headers_payload_and_value() {
    let jws = Jws::open(&compact(&protected(r#","kid":"k""#), b"content")).unwrap();
    assert_eq!(jws.serialization(), Serialization::Compact);
    assert_eq!(jws.payload(), Some(&b"content"[..]));
    assert_eq!(jws.encoded_payload(), Some(b64url(b"content").as_bytes()));
    let [signature] = jws.signatures() else {
        panic!("one signature")
    };
    let certificate = common::certificate_der("signer-rsa");
    assert_eq!(signature.alg(), Some("RS256"));
    assert_eq!(
        signature.algorithm(),
        Some(SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256))
    );
    assert_eq!(signature.certificates(), std::slice::from_ref(&certificate));
    assert_eq!(
        signature.x5t_s256(),
        Some(&sha2::Sha256::digest(&certificate)[..])
    );
    assert_eq!(
        signature.claimed_time(),
        Some(&ClaimedTime::Iat(1_700_000_000))
    );
    assert!(signature.b64());
    assert_eq!(signature.signature_value(), VALUE);
    assert_eq!(signature.header("kid"), Some(&br#""k""#[..]));
    assert!(signature.defects().is_empty(), "{:?}", signature.defects());
    assert!(!jws.trailing_line_break());
}

#[test]
fn a_line_break_after_a_compact_jws_is_read_past() {
    let mut bytes = compact(&protected(""), b"content");
    bytes.extend_from_slice(b"\r\n");
    let jws = Jws::open(&bytes).unwrap();
    assert!(jws.trailing_line_break());
    assert_eq!(jws.payload(), Some(&b"content"[..]));
}

#[test]
fn a_detached_compact_jws_has_no_payload() {
    let text = format!("{}..{}", b64url(protected("").as_bytes()), b64url(VALUE));
    let jws = Jws::open(text.as_bytes()).unwrap();
    assert_eq!(jws.payload(), None);
}

#[test]
fn a_flattened_jws_keeps_every_etsiu_component_as_found() {
    let token = b"time stamp token";
    let sig_tst = format!(
        r#"{{"sigTst":{{"tstTokens":[{{"val":"{}"}}]}}}}"#,
        b64(token)
    );
    let x_vals = r#"{"xVals":[{"x509Cert":"AAAA"}]}"#;
    let header = format!(
        r#"{{"etsiU":["{}", "{}"]}}"#,
        b64url(sig_tst.as_bytes()),
        b64url(x_vals.as_bytes())
    );
    let jws = Jws::open(&flattened(&protected(""), Some(&header), b"content")).unwrap();
    assert_eq!(jws.serialization(), Serialization::Flattened);
    let signature = &jws.signatures()[0];
    let [time_stamp] = signature.signature_time_stamps() else {
        panic!("one sigTst")
    };
    assert_eq!(time_stamp.tokens(), [token.to_vec()]);
    let components = signature.etsi_u();
    assert_eq!(components.len(), 2);
    assert_eq!(components[1].name(), Some("xVals"));
    assert_eq!(components[1].encoding(), Encoding::Base64Url);
    assert_eq!(components[1].raw(), b64url(x_vals.as_bytes()).as_bytes());
    assert_eq!(components[1].json(), x_vals.as_bytes());
    assert_eq!(signature.unprotected_header(), Some(header.as_bytes()));
    assert!(signature.defects().is_empty(), "{:?}", signature.defects());
}

#[test]
fn clear_etsiu_components_keep_their_whitespace() {
    let component = r#"{ "arcTst" : { "tstTokens" : [ ] } }"#;
    let header = format!(r#"{{"etsiU":[{component}]}}"#);
    let jws = Jws::open(&flattened(&protected(""), Some(&header), b"c")).unwrap();
    let signature = &jws.signatures()[0];
    assert_eq!(signature.etsi_u()[0].encoding(), Encoding::Clear);
    assert_eq!(signature.etsi_u()[0].raw(), component.as_bytes());
    assert_eq!(signature.etsi_u()[0].name(), Some("arcTst"));
}

#[test]
fn countersignatures_nest_in_compact_and_json_form() {
    let inner = String::from_utf8(compact(&protected(""), b"")).unwrap();
    let nested = format!(
        r#"{{"cSig":"{}"}}"#,
        String::from_utf8(compact(&protected(r#","kid":"deepest""#), b"")).unwrap()
    );
    let json_form = format!(
        r#"{{"cSig":{{"protected":"{}","header":{{"etsiU":["{}"]}},"signature":"{}"}}}}"#,
        b64url(protected(r#","kid":"json""#).as_bytes()),
        b64url(nested.as_bytes()),
        b64url(VALUE)
    );
    let header = format!(
        r#"{{"etsiU":["{}","{}"]}}"#,
        b64url(format!(r#"{{"cSig":"{inner}"}}"#).as_bytes()),
        b64url(json_form.as_bytes())
    );
    let jws = Jws::open(&general(&[entry(&protected(""), Some(&header))], b"c")).unwrap();
    assert_eq!(jws.serialization(), Serialization::General);
    let counters = jws.signatures()[0].countersignatures();
    assert_eq!(counters.len(), 2);
    assert_eq!(counters[1].header("kid"), Some(&br#""json""#[..]));
    let deepest = &counters[1].countersignatures()[0];
    assert_eq!(deepest.header("kid"), Some(&br#""deepest""#[..]));
}

#[test]
fn a_general_jws_reads_every_signature() {
    let second = protected(r#","sigT":"x""#).replace(r#","iat":1700000000"#, "");
    let jws = Jws::open(&general(
        &[entry(&protected(""), None), entry(&second, None)],
        b"content",
    ))
    .unwrap();
    assert_eq!(jws.signatures().len(), 2);
    assert_eq!(
        jws.signatures()[1].claimed_time(),
        Some(&ClaimedTime::SigT("x".to_owned()))
    );
}

#[test]
fn detached_content_by_uri_hash_and_b64_false() {
    let hash = sha2::Sha256::digest(b"content");
    let sig_d = format!(
        r#","b64":false,"crit":["b64","sigD"],"sigD":{{"mId":"http://uri.etsi.org/19182/ObjectIdByURIHash","pars":["a%20b.txt"],"hashM":"S256","hashV":["{}"],"ctys":["text/plain"]}}"#,
        b64url(&hash)
    );
    let text = format!(
        r#"{{"protected":"{}","signature":"{}"}}"#,
        b64url(protected(&sig_d).as_bytes()),
        b64url(VALUE)
    );
    let jws = Jws::open(text.as_bytes()).unwrap();
    assert_eq!(jws.payload(), None);
    let signature = &jws.signatures()[0];
    assert!(!signature.b64());
    assert_eq!(signature.crit(), ["b64", "sigD"]);
    let signed = signature.signed_data().unwrap();
    assert_eq!(signed.mechanism(), &Mechanism::ObjectIdByUriHash);
    assert_eq!(signed.uris(), ["a%20b.txt"]);
    assert_eq!(signed.hash_algorithm(), Some("S256"));
    assert_eq!(signed.hashes(), [hash.to_vec()]);
    assert_eq!(signed.content_types(), ["text/plain"]);
    assert!(signature.defects().is_empty(), "{:?}", signature.defects());
}

#[test]
fn an_unencoded_payload_is_read_as_is() {
    let header = protected(r#","b64":false,"crit":["b64"]"#);
    let text = format!("{}.$.{}", b64url(header.as_bytes()), b64url(VALUE));
    let jws = Jws::open(text.as_bytes()).unwrap();
    assert_eq!(jws.payload(), Some(&b"$"[..]));
}

#[test]
fn signed_properties_are_typed() {
    let token = b"content time stamp";
    let extra = format!(
        r#","sigPId":{{"id":{{"id":"urn:oid:1.2.3","desc":"policy"}},"digAlg":"S256","digVal":"AQID","digPSp":true,"sigPQuals":[{{"spURI":"http://p.test"}}]}},"srCms":[{{"commId":{{"id":"http://uri.etsi.org/01903/v1.2.2#ProofOfOrigin"}}}}],"sigPl":{{"addressCountry":"ES","addressLocality":"Madrid"}},"srAts":{{"claimed":[{{"role":"tester"}}]}},"adoTst":{{"tstTokens":[{{"val":"{}"}}]}},"x5t#o":{{"digAlg":"S512","digVal":"AQID"}}"#,
        b64(token)
    );
    let header = protected(&extra).replace(r#","x5t#S256":"#, r#","dropped":"#);
    let jws = Jws::open(&compact(&header, b"c")).unwrap();
    let signature = &jws.signatures()[0];
    let policy = signature.policy().unwrap();
    assert_eq!(policy.id(), "urn:oid:1.2.3");
    assert_eq!(policy.description(), Some("policy"));
    assert_eq!(policy.digest(), Some(&[1, 2, 3][..]));
    assert_eq!(policy.digest_spec(), Some(true));
    assert_eq!(
        policy.qualifiers(),
        [br#"{"spURI":"http://p.test"}"#.to_vec()]
    );
    assert_eq!(
        signature.commitments()[0].id(),
        "http://uri.etsi.org/01903/v1.2.2#ProofOfOrigin"
    );
    assert_eq!(signature.place().unwrap().country(), Some("ES"));
    assert_eq!(signature.place().unwrap().locality(), Some("Madrid"));
    assert_eq!(
        signature.attributes().unwrap().claimed(),
        [br#"{"role":"tester"}"#.to_vec()]
    );
    assert_eq!(
        signature.content_time_stamp().unwrap().tokens(),
        [token.to_vec()]
    );
    assert_eq!(signature.x5t_o().unwrap().algorithm(), "S512");
    assert_eq!(signature.x5t_o().unwrap().digest(), [1, 2, 3]);
    assert!(signature.defects().is_empty(), "{:?}", signature.defects());
}

#[test]
fn escapes_and_non_ascii_are_decoded_and_kept() {
    let header = protected(
        r#","sigPl":{"addressLocality":"M\u00e1laga \"centro\"","addressRegion":"Andalucía"}"#,
    );
    let jws = Jws::open(&compact(&header, b"c")).unwrap();
    let signature = &jws.signatures()[0];
    let place = signature.place().unwrap();
    assert_eq!(place.locality(), Some("Málaga \"centro\""));
    assert_eq!(place.region(), Some("Andalucía"));
    assert_eq!(signature.protected_header(), header.as_bytes());
}

#[test]
fn what_rades_does_not_know_comes_back_raw() {
    let header = protected(r#","custom" : { "a" : [1, 2.50] }"#);
    let text = format!(
        r#"{{"payload":"{}",{},"extra" : [ true ]}}"#,
        b64url(b"c"),
        entry(&header, Some(r#"{"note":"x"}"#))
    );
    let jws = Jws::open(text.as_bytes()).unwrap();
    assert_eq!(
        jws.extra_members(),
        [("extra".to_owned(), b"[ true ]".to_vec())]
    );
    let signature = &jws.signatures()[0];
    assert_eq!(
        signature.header("custom"),
        Some(&br#"{ "a" : [1, 2.50] }"#[..])
    );
    assert_eq!(signature.header("note"), Some(&br#""x""#[..]));
    assert!(signature.header_names().contains(&"custom"));
}

#[test]
fn a_general_jws_with_no_signature_opens_empty() {
    let jws = Jws::open(br#"{"payload":"YQ","signatures":[]}"#).unwrap();
    assert!(jws.signatures().is_empty());
    assert_eq!(jws.payload(), Some(&b"a"[..]));
}
