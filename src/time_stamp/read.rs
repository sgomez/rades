//! The response and the `TSTInfo` of RFC 3161, in BER or DER.

use std::time::Duration;

use der::asn1::{Any, BitString, Int};
use der::{DateTime, Tag, Tagged};

use super::MessageImprint;
use crate::ObjectIdentifier;
use crate::ber::{self, Element};

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const SEQUENCE: u8 = 0x30;
const TSA: u8 = 0xa0;
const EXTENSIONS: u8 = 0xa1;

/// `PKIStatusInfo`, the free text and the failures joined in `reason`.
pub(super) struct Status {
    pub(super) code: u32,
    pub(super) reason: String,
}

impl Status {
    fn from_element(element: Element<'_>) -> ber::Result<Self> {
        let mut fields = element.children(SEQUENCE)?;
        let code = fields.read()?.decode()?;
        let mut reasons = Vec::new();
        if let Some(texts) = fields.read_if(SEQUENCE)? {
            for text in texts.children(SEQUENCE)? {
                reasons.push(text?.decode::<String>()?);
            }
        }
        if let Some(failures) = fields.read_if(BIT_STRING)? {
            let failures = failures.decode::<BitString>()?;
            let set = (0..).zip(failures.bits()).filter(|(_, set)| *set);
            reasons.extend(set.map(|(bit, _)| failure(bit)));
        }
        fields.finish()?;
        Ok(Self {
            code,
            reason: reasons.join("; "),
        })
    }
}

/// The name RFC 3161 gives to a bit of `PKIFailureInfo`.
fn failure(bit: u32) -> String {
    match bit {
        0 => "badAlg",
        2 => "badRequest",
        5 => "badDataFormat",
        14 => "timeNotAvailable",
        15 => "unacceptedPolicy",
        16 => "unacceptedExtension",
        17 => "addInfoNotAvailable",
        25 => "systemFailure",
        _ => return format!("failure {bit}"),
    }
    .to_owned()
}

/// `TimeStampResp`, its token not yet read.
pub(super) struct Response<'a> {
    pub(super) status: Status,
    pub(super) token: Option<Element<'a>>,
}

impl<'a> Response<'a> {
    pub(super) fn from_ber(ber: &'a [u8]) -> ber::Result<Self> {
        let mut fields = Element::from_ber(ber)?.children(SEQUENCE)?;
        let status = Status::from_element(fields.read()?)?;
        let token = fields.read_if(SEQUENCE)?;
        fields.finish()?;
        Ok(Self { status, token })
    }
}

/// `TSTInfo` without its accuracy, ordering and extensions.
pub(super) struct TstInfo {
    pub(super) policy: ObjectIdentifier,
    pub(super) message_imprint: MessageImprint,
    pub(super) serial_number: Int,
    pub(super) time: Duration,
    pub(super) nonce: Option<Int>,
    /// The contents of `tsa`, a `GeneralName`.
    pub(super) tsa: Option<Vec<u8>>,
}

impl TstInfo {
    pub(super) fn from_ber(ber: &[u8]) -> ber::Result<Self> {
        let mut fields = Element::from_ber(ber)?.children(SEQUENCE)?;
        fields.read()?.decode::<u8>()?;
        let policy = fields.read()?.decode()?;
        let message_imprint = fields.read()?.decode()?;
        let serial_number = fields.read()?.decode()?;
        let time = generalized_time(&fields.read()?.decode()?)?;
        fields.read_if(SEQUENCE)?;
        fields.read_if(BOOLEAN)?;
        let nonce = fields.read_if(INTEGER)?.map(Element::decode).transpose()?;
        let tsa = fields.read_if(TSA)?.map(|tsa| tsa.contents().to_vec());
        fields.read_if(EXTENSIONS)?;
        fields.finish()?;
        Ok(Self {
            policy,
            message_imprint,
            serial_number,
            time,
            nonce,
            tsa,
        })
    }
}

/// The time since the Unix epoch; unlike RFC 5280, RFC 3161 allows fractions of a second.
fn generalized_time(value: &Any) -> der::Result<Duration> {
    let error = || der::Error::from(Tag::GeneralizedTime.value_error());
    value.tag().assert_eq(Tag::GeneralizedTime)?;
    let text = value.value().strip_suffix(b"Z").ok_or_else(error)?;
    let (seconds, fraction) = match text.split_at_checked(14).ok_or_else(error)? {
        (seconds, b"") => (seconds, &b"0"[..]),
        (seconds, [b'.', fraction @ ..]) => (seconds, fraction),
        _ => return Err(error()),
    };
    if fraction.is_empty() || !text[..14].iter().chain(fraction).all(u8::is_ascii_digit) {
        return Err(error());
    }
    let number = |digits: &[u8]| digits.iter().fold(0, |n, d| n * 10 + u16::from(d - b'0'));
    let pair = |at: usize| number(&seconds[at..at + 2]).to_le_bytes()[0];
    let time = DateTime::new(
        number(&seconds[..4]),
        pair(4),
        pair(6),
        pair(8),
        pair(10),
        pair(12),
    )?;
    let nanoseconds = fraction
        .iter()
        .chain(std::iter::repeat(&b'0'))
        .take(9)
        .fold(0, |n, d| n * 10 + u32::from(d - b'0'));
    Ok(time.unix_duration() + Duration::from_nanos(nanoseconds.into()))
}
