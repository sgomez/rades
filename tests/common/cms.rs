//! CMS structures taken apart and put together in DER, without rades.

use super::split;

const ID_SIGNED_DATA_TLV: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut der = vec![tag];
    match len {
        0..0x80 => der.push(u8::try_from(len).unwrap()),
        0x80..0x100 => der.extend([0x81, u8::try_from(len).unwrap()]),
        _ => {
            der.push(0x82);
            der.extend(u16::try_from(len).unwrap().to_be_bytes());
        }
    }
    der.extend(content);
    der
}

pub fn elements(mut der: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !der.is_empty() {
        let (_, _, rest) = split(der);
        out.push(der[..der.len() - rest.len()].to_vec());
        der = rest;
    }
    out
}

pub fn children(der: &[u8]) -> Vec<Vec<u8>> {
    elements(split(der).1)
}

/// The fields of the `SignedData`.
pub fn signed_data(signature: &[u8]) -> Vec<Vec<u8>> {
    children(&children(&children(signature)[1])[0])
}

pub fn signer_infos(signature: &[u8]) -> Vec<Vec<u8>> {
    children(signed_data(signature).last().unwrap())
}

pub fn content_info(signed_data: &[Vec<u8>]) -> Vec<u8> {
    let signed_data = tlv(0x30, &signed_data.concat());
    tlv(
        0x30,
        &[ID_SIGNED_DATA_TLV, &tlv(0xa0, &signed_data)].concat(),
    )
}

/// The signature with these `SignerInfo`.
pub fn with_signer_infos(signature: &[u8], infos: &[Vec<u8>]) -> Vec<u8> {
    let mut fields = signed_data(signature);
    *fields.last_mut().unwrap() = tlv(0x31, &infos.concat());
    content_info(&fields)
}

pub fn attribute(oid: &[u8], value: &[u8]) -> Vec<u8> {
    tlv(0x30, &[oid, &tlv(0x31, value)].concat())
}

/// The `SignerInfo` with these attributes as its unsigned ones.
pub fn with_unsigned(info: &[u8], attributes: &[u8]) -> Vec<u8> {
    let fields = split(info).1;
    tlv(0x30, &[fields, &tlv(0xa1, attributes)].concat())
}

/// The signature of `signer-rsa` over SHA-256 with its signed attributes edited, put in order and
/// signed again: what rades reads and does not make.
pub fn resigned(signature: &[u8], edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    resigned_by("signer-rsa", signature, edit)
}

/// The same with the key `pki/<key>.key`, that of its signer.
pub fn resigned_by(key: &str, signature: &[u8], edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    let mut fields = children(&signer_infos(signature)[0]);
    let mut attributes = children(&fields[3]);
    edit(&mut attributes);
    attributes.sort();
    let signed = attributes.concat();
    fields[3] = tlv(0xa0, &signed);
    fields[5] = tlv(0x04, &super::sign_rsa_sha256_with(key, &tlv(0x31, &signed)));
    with_signer_infos(signature, &[tlv(0x30, &fields.concat())])
}

/// The DER of every `SET OF` in the signature is in order, and every length is definite and minimal.
pub fn assert_der(der: &[u8]) {
    for element in elements(der) {
        let (header, value, _) = split(&element);
        assert_eq!(tlv(header[0], value), element);
        if header[0] & 0x20 != 0 {
            assert_der(value);
            if header[0] == 0x31 {
                assert!(elements(value).is_sorted());
            }
        }
    }
}

/// The signature whose only signer names `signer` by its subject key identifier, with these
/// certificates.
pub fn with_key_identifier(signature: &[u8], signer: &[u8], certificates: &[Vec<u8>]) -> Vec<u8> {
    let ski = b"\x06\x03\x55\x1d\x0e\x04\x16\x04\x14";
    let at = signer.windows(ski.len()).position(|w| w == ski).unwrap() + ski.len();
    let mut info = children(&signer_infos(signature)[0]);
    info[1] = tlv(0x80, &signer[at..at + 20]);
    let mut fields = signed_data(signature);
    let at = fields.len() - 2;
    fields[at] = tlv(0xa0, &certificates.concat());
    *fields.last_mut().unwrap() = tlv(0x31, &tlv(0x30, &info.concat()));
    content_info(&fields)
}
