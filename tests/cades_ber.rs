//! Decoding signatures in BER: indefinite lengths, chunked content and hostile input.

mod common;

use rades::cades;

const END: [u8; 2] = [0, 0];
const SHA256_TLV: &[u8] = b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01";
const MD5_TLV: &[u8] = b"\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x05";
const COUNTERSIGNATURE_TLV: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06";

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, 0x84];
    out.extend(u32::try_from(value.len()).unwrap().to_be_bytes());
    out.extend(value);
    out
}

/// Splits the first DER TLV into its header, its value and what follows.
fn split(der: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let (header, len) = match der[1] {
        short if short < 0x80 => (2, usize::from(short)),
        long => {
            let end = 2 + usize::from(long & 0x7f);
            let len = der[2..end]
                .iter()
                .fold(0, |len, b| len << 8 | usize::from(*b));
            (end, len)
        }
    };
    (
        &der[..header],
        &der[header..header + len],
        &der[header + len..],
    )
}

/// The certificates of the test PKI, in DER.
fn certificates() -> Vec<Vec<u8>> {
    std::fs::read_dir(common::path("pki"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter_map(|file| Some(common::certificate_der(file.strip_suffix(".crt")?)))
        .collect()
}

/// Re-encodes `der` with indefinite lengths at every level, except within a TLV in `kept`.
fn indefinite(der: &[u8], kept: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = der;
    while !rest.is_empty() {
        let (header, value, tail) = split(rest);
        let whole = &rest[..rest.len() - tail.len()];
        if header[0] & 0x20 == 0 || kept.iter().any(|k| k == whole) {
            out.extend(whole);
        } else {
            out.extend([header[0], 0x80]);
            out.extend(indefinite(value, kept));
            out.extend(END);
        }
        rest = tail;
    }
    out
}

fn replace(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while let Some(at) = rest.windows(from.len()).position(|w| w == from) {
        out.extend(&rest[..at]);
        out.extend(to);
        rest = &rest[at + from.len()..];
    }
    assert!(!out.is_empty(), "nothing to replace");
    out.extend(rest);
    out
}

fn error(signature: &[u8]) -> String {
    cades::decode(signature).unwrap_err().to_string()
}

#[test]
fn every_signature_decodes_in_ber_as_in_der() {
    let certificates = certificates();
    let mut attached = 0;
    let mut detached = 0;
    for directory in ["pki", "cades", "autofirma", "dss"] {
        for entry in std::fs::read_dir(common::path(directory)).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if !path.extension().is_some_and(|e| e == "p7m" || e == "p7s")
                || name == "cades-bb-ber.p7m"
                || name.starts_with("countersign")
            {
                continue;
            }
            let der = std::fs::read(&path).unwrap();
            let decoded = cades::decode(&der).unwrap();
            assert_eq!(
                cades::decode(&indefinite(&der, &certificates)).as_ref(),
                Ok(&decoded),
                "{name}"
            );
            *if decoded.content().is_some() {
                &mut attached
            } else {
                &mut detached
            } += 1;
        }
    }
    assert!(attached > 0 && detached > 0);
}

#[test]
fn a_streamed_openssl_signature_decodes() {
    let decoded = cades::decode(&common::read("pki/cades-bb-ber.p7m")).unwrap();
    let content = common::read("pki/content.txt").repeat(500);
    assert_eq!(decoded.content(), Some(content.as_slice()));
    let signer = &decoded.signers()[0];
    assert_eq!(
        signer.certificate(),
        Some(&common::certificate("signer-rsa"))
    );
    let digest = <sha2::Sha256 as sha2::Digest>::digest(&content);
    assert_eq!(signer.message_digest(), Some(digest.as_slice()));
}

#[test]
fn the_commitment_type_is_read_in_ber() {
    let der = common::read("cades/bb-detached-rsa-sha256-commitment-qualified.p7m");
    let expected = cades::decode(&der).unwrap().signers()[0]
        .commitment_type()
        .cloned();
    assert!(expected.is_some());
    let ber = indefinite(&der, &certificates());
    assert_ne!(ber, der);
    assert_eq!(
        cades::decode(&ber).unwrap().signers()[0]
            .commitment_type()
            .cloned(),
        expected
    );
}

/// The attached golden vector in BER, with `e_content` as its encapsulated `OCTET STRING`.
fn with_content(e_content: &[u8]) -> Vec<u8> {
    let content = common::read("cades/content.txt");
    let mut original = vec![0x04, u8::try_from(content.len()).unwrap()];
    original.extend(content);
    replace(
        &indefinite(
            &common::read("cades/bb-attached-rsa-sha256.p7m"),
            &certificates(),
        ),
        &original,
        e_content,
    )
}

#[test]
fn chunked_content_comes_back_as_one_byte_string() {
    let nested = b"\x24\x80\x04\x02\x00\x00\x24\x80\x04\x03\x30\x80\x01\x04\x00\x00\x00\x24\x04\x04\x02ab\x00\x00";
    let decoded = cades::decode(&with_content(nested)).unwrap();
    assert_eq!(decoded.content(), Some(&b"\x00\x00\x30\x80\x01ab"[..]));
}

#[test]
fn a_chunk_of_another_type_is_rejected() {
    assert_eq!(
        error(&with_content(b"\x24\x80\x0c\x01a\x00\x00")),
        "malformed signature: unexpected tag 0x0c, expected 0x04"
    );
}

#[test]
fn an_unsigned_attribute_keeps_its_value_as_received() {
    let der = common::read("autofirma/countersign-ecdsa-by-rsa.p7s");
    let decoded = cades::decode(&der).unwrap();
    let in_ber = cades::decode(&indefinite(&der, &certificates())).unwrap();
    let [countersignature] = in_ber.signers()[0].unsigned_attributes() else {
        panic!("one unsigned attribute expected")
    };
    let value = &decoded.signers()[0].unsigned_attributes()[0].values()[0];
    assert_eq!(countersignature.values(), [indefinite(value, &[])]);
    assert_eq!(
        in_ber.signers()[0].signed_attributes(),
        decoded.signers()[0].signed_attributes()
    );
}

#[test]
fn a_certificate_in_ber_is_rejected_rather_than_altered() {
    let ber = indefinite(&common::read("cades/bb-detached-rsa-sha256.p7m"), &[]);
    assert!(error(&ber).starts_with("malformed signature: "));
}

#[test]
fn md5_is_rejected_in_ber() {
    for (file, algorithm, md5) in [
        ("cades/bb-detached-rsa-sha256.p7m", SHA256_TLV, MD5_TLV),
        (
            "cades/bb-detached-rsa-sha256.p7m",
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b",
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x04",
        ),
    ] {
        let ber = indefinite(&common::read(file), &certificates());
        assert_eq!(
            error(&replace(&ber, algorithm, md5)),
            "rejected digest algorithm MD5"
        );
    }
}

#[test]
fn md5_in_a_countersignature_is_rejected_in_ber() {
    let ber = indefinite(
        &common::read("autofirma/countersign-ecdsa-by-rsa.p7s"),
        &certificates(),
    );
    let at = ber
        .windows(COUNTERSIGNATURE_TLV.len())
        .position(|w| w == COUNTERSIGNATURE_TLV)
        .unwrap();
    let mut md5 = ber[..at].to_vec();
    md5.extend(replace(&ber[at..], SHA256_TLV, MD5_TLV));
    assert_eq!(error(&md5), "rejected digest algorithm MD5");
}

#[test]
fn truncated_ber_is_an_error() {
    let signature = with_content(b"\x24\x80\x04\x01a\x04\x01b\x00\x00");
    cades::decode(&signature).unwrap();
    for len in 0..signature.len() {
        assert!(
            error(&signature[..len]).starts_with("malformed signature: "),
            "truncated to {len} bytes"
        );
    }
}

#[test]
fn corrupted_ber_does_not_panic() {
    let signature = with_content(b"\x24\x80\x04\x01a\x04\x01b\x00\x00");
    for at in 0..signature.len() {
        for flip in [0x01, 0x20, 0x80, 0xff] {
            let mut corrupted = signature.clone();
            corrupted[at] ^= flip;
            let _ = cades::decode(&corrupted);
        }
    }
}

#[test]
fn a_missing_end_of_contents_is_an_error() {
    let signature = with_content(b"\x04\x01a");
    assert_eq!(
        error(&signature[..signature.len() - END.len()]),
        "malformed signature: missing end-of-contents"
    );
}

#[test]
fn an_end_of_contents_within_a_definite_length_is_an_error() {
    assert_eq!(
        error(&with_content(b"\x24\x05\x04\x01a\x00\x00")),
        "malformed signature: unexpected end-of-contents"
    );
}

#[test]
fn a_length_beyond_the_input_is_an_error() {
    for chunk in [
        &b"\x24\x80\x04\x84\x7f\xff\xff\xffa\x00\x00"[..],
        b"\x24\x80\x04\x89\x01\x00\x00\x00\x00\x00\x00\x00\x00a\x00\x00",
        b"\x24\x03\x04\x02a",
    ] {
        assert_eq!(
            error(&with_content(chunk)),
            "malformed signature: length beyond the end of the input"
        );
    }
}

#[test]
fn an_indefinite_length_on_a_primitive_is_an_error() {
    assert_eq!(
        error(&with_content(b"\x04\x80a\x00\x00")),
        "malformed signature: indefinite length on a primitive"
    );
}

#[test]
fn bytes_after_the_signature_are_an_error() {
    let mut signature = with_content(b"\x04\x01a");
    signature.push(0);
    assert_eq!(
        error(&signature),
        "malformed signature: unexpected data after the last element"
    );
}

const TOO_DEEP: &str = "malformed signature: nested more than 64 levels deep";

#[test]
fn excessive_nesting_is_an_error() {
    assert_eq!(error(&b"\x30\x80".repeat(1_000_000)), TOO_DEEP);
    let mut chunks = b"\x24\x80".repeat(100);
    chunks.extend(END.repeat(100));
    assert_eq!(error(&with_content(&chunks)), TOO_DEEP);
}

/// A signature countersigned `depth` times, each one over the previous.
fn countersigned(depth: usize) -> Vec<u8> {
    let fields = [
        &b"\x02\x01\x03\x80\x01\x01"[..],
        &tlv(0x30, SHA256_TLV),
        &tlv(0x30, b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"),
        b"\x04\x01\x01",
    ]
    .concat();
    let mut signer = tlv(0x30, &fields);
    for _ in 0..depth {
        let attribute = [COUNTERSIGNATURE_TLV, &tlv(0x31, &signer)].concat();
        let unsigned = tlv(0xa1, &tlv(0x30, &attribute));
        signer = tlv(0x30, &[fields.as_slice(), &unsigned].concat());
    }
    let signed_data = [
        &b"\x02\x01\x03"[..],
        &tlv(0x31, &tlv(0x30, SHA256_TLV)),
        &tlv(0x30, b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"),
        &tlv(0x31, &signer),
    ]
    .concat();
    let content_info = [
        &b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"[..],
        &tlv(0xa0, &tlv(0x30, &signed_data)),
    ]
    .concat();
    tlv(0x30, &content_info)
}

#[test]
fn a_chain_of_countersignatures_is_bounded() {
    assert_eq!(
        cades::decode(&countersigned(10)).unwrap().signers().len(),
        1
    );
    assert_eq!(error(&countersigned(1_000)), TOO_DEEP);
}
