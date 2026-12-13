//! Generators of the round trip: the cases it signs and reads back.

use der::Encode;
use der::asn1::{ObjectIdentifier, Utf8StringRef};
use proptest::prelude::*;
use rades::{
    CommitmentQualifier, CommitmentType, CommitmentTypeIndication, DisplayText, DocSpecification,
    ExplicitPolicy, NoticeReference, PolicyDocument, PolicyHashAlgorithm, PolicyQualifier,
    SignaturePolicyStore, SignerLocation, UserNotice,
};

use super::{DIGESTS, P521, SHORT_DIGESTS, SIGNERS, hash, oid};

/// From 2026-10-21T12:00:00Z, after the test signers' `notBefore`, to the year 2122.
pub(crate) const SIGNING_TIMES: std::ops::Range<u64> = 1_792_584_000..4_800_000_000;
/// 2050-01-01T00:00:00Z, where `UTCTime` gives way to `GeneralizedTime`.
pub(crate) const YEAR_2050: u64 = 2_524_608_000;

pub(crate) fn content() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(Vec::new()),
        prop::collection::vec(any::<u8>(), 1..256),
        (any::<u8>(), 20_000..70_000usize).prop_map(|(byte, len)| vec![byte; len]),
    ]
}

pub(crate) fn signing_time() -> impl Strategy<Value = u64> {
    prop_oneof![
        SIGNING_TIMES,
        (YEAR_2050 - 5)..(YEAR_2050 + 5),
        Just(SIGNING_TIMES.start),
    ]
}

pub(crate) fn object_identifier() -> impl Strategy<Value = ObjectIdentifier> {
    (
        0..3u32,
        1..40u32,
        prop::collection::vec(1..100_000u32, 0..5),
    )
        .prop_map(|(first, second, rest)| {
            let arcs: Vec<String> = [first, second]
                .into_iter()
                .chain(rest)
                .map(|arc| arc.to_string())
                .collect();
            oid(&arcs.join("."))
        })
}

pub(crate) fn commitment() -> impl Strategy<Value = CommitmentTypeIndication> {
    let qualifier = (object_identifier(), prop::option::of(text())).prop_map(|(oid, value)| {
        let qualifier = CommitmentQualifier::new(oid);
        match value {
            Some(text) => qualifier.value(Utf8StringRef::new(&text).unwrap().to_der().unwrap()),
            None => qualifier,
        }
    });
    (
        prop_oneof![
            (0..6usize).prop_map(|n| CommitmentType::from_oid(oid(&format!(
                "1.2.840.113549.1.9.16.6.{}",
                n + 1
            )))),
            object_identifier().prop_map(CommitmentType::from_oid),
        ],
        prop::collection::vec(qualifier, 0..4),
    )
        .prop_map(|(commitment_type, qualifiers)| {
            qualifiers
                .into_iter()
                .fold(CommitmentTypeIndication::new(commitment_type), |i, q| {
                    i.qualifier(q)
                })
        })
}

pub(crate) fn bytes() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..40)
}

pub(crate) fn text() -> impl Strategy<Value = String> {
    "[ -~]{0,30}"
}

fn filled_text() -> impl Strategy<Value = String> {
    "[ -~]{1,30}"
}

pub(crate) fn display_text() -> impl Strategy<Value = DisplayText> {
    prop_oneof![
        "[ -~]{1,30}".prop_map(DisplayText::Visible),
        "[a-zñ€ ]{1,30}".prop_map(DisplayText::Bmp),
        "[a-zñ€ ]{1,30}".prop_map(DisplayText::Utf8),
    ]
}

pub(crate) fn qualifier() -> impl Strategy<Value = PolicyQualifier> {
    let notice = (
        prop::option::of((display_text(), prop::collection::vec(any::<u32>(), 0..4))),
        prop::option::of(display_text()),
    )
        .prop_map(|(reference, explicit_text)| UserNotice {
            notice_ref: reference.map(|(organization, notice_numbers)| NoticeReference {
                organization,
                notice_numbers,
            }),
            explicit_text,
        });
    prop_oneof![
        text().prop_map(PolicyQualifier::Spuri),
        notice.prop_map(PolicyQualifier::UserNotice),
        object_identifier()
            .prop_map(|oid| PolicyQualifier::DocSpecification(DocSpecification::Oid(oid))),
        text().prop_map(|uri| PolicyQualifier::DocSpecification(DocSpecification::Uri(uri))),
    ]
}

pub(crate) fn signature_policy() -> impl Strategy<Value = ExplicitPolicy> {
    let algorithm = prop_oneof![
        Just(PolicyHashAlgorithm::Sha1),
        (0..DIGESTS.len()).prop_map(|i| PolicyHashAlgorithm::Digest(DIGESTS[i])),
    ];
    (
        object_identifier(),
        algorithm,
        any::<u8>(),
        prop::collection::vec(qualifier(), 0..5),
    )
        .prop_map(|(identifier, algorithm, byte, qualifiers)| {
            let len = match algorithm {
                PolicyHashAlgorithm::Digest(digest) => hash(digest, &[]).len(),
                _ => 20,
            };
            qualifiers.into_iter().fold(
                ExplicitPolicy::new(identifier, algorithm, vec![byte; len]),
                ExplicitPolicy::qualifier,
            )
        })
}

pub(crate) fn policy_store() -> impl Strategy<Value = SignaturePolicyStore> {
    (
        prop_oneof![
            object_identifier().prop_map(DocSpecification::Oid),
            text().prop_map(DocSpecification::Uri),
        ],
        prop_oneof![
            bytes().prop_map(PolicyDocument::Encoded),
            text().prop_map(PolicyDocument::LocalUri),
        ],
    )
        .prop_map(|(specification, document)| SignaturePolicyStore::new(specification, document))
}

/// Whether the policy hash is known and, being a random one, cannot contradict the document.
fn admits(policy: &ExplicitPolicy, store: &SignaturePolicyStore) -> bool {
    policy.hash()[0] != 0
        && (policy.hash_algorithm() == PolicyHashAlgorithm::Sha1
            || matches!(store.document(), PolicyDocument::LocalUri(_)))
}

pub(crate) fn signer_location() -> impl Strategy<Value = SignerLocation> {
    (
        prop::option::of(filled_text()),
        prop::option::of(filled_text()),
        prop::option::of(prop::collection::vec(filled_text(), 1..=6)),
    )
        .prop_filter("a location has a field", |(c, l, p)| {
            c.is_some() || l.is_some() || p.is_some()
        })
        .prop_map(|(country, locality, address)| {
            let mut location = SignerLocation::new();
            if let Some(country) = country {
                location = location.country(country);
            }
            if let Some(locality) = locality {
                location = location.locality(locality);
            }
            if let Some(address) = address {
                location = location.postal_address(address);
            }
            location
        })
}

#[derive(Debug, Clone)]
pub(crate) struct Case {
    pub(crate) attached: bool,
    pub(crate) content: Vec<u8>,
    pub(crate) signing_time: u64,
    pub(crate) signer: usize,
    pub(crate) pss: bool,
    pub(crate) digest: usize,
    pub(crate) mime_type: Option<String>,
    pub(crate) hints: Option<(Option<String>, ObjectIdentifier)>,
    pub(crate) identifier: Option<Vec<u8>>,
    pub(crate) reference: Option<(ObjectIdentifier, Vec<u8>, Vec<u8>)>,
    pub(crate) policy: Option<ExplicitPolicy>,
    pub(crate) store: Option<SignaturePolicyStore>,
    pub(crate) commitment: Option<CommitmentTypeIndication>,
    pub(crate) location: Option<SignerLocation>,
    pub(crate) roles: Option<Vec<String>>,
    /// 0 signer only, 1 with its chain, 2 none.
    pub(crate) certificates: u8,
}

pub(crate) fn case() -> impl Strategy<Value = Case> {
    let basics = (
        any::<bool>(),
        content(),
        signing_time(),
        0..SIGNERS.len(),
        any::<bool>(),
        0..DIGESTS.len(),
    );
    let attributes = (
        prop::option::of(text()),
        prop::option::of((prop::option::of(text()), object_identifier())),
        prop::option::of(bytes()),
        prop::option::of((object_identifier(), bytes(), bytes())),
        prop::option::of(signature_policy()),
        prop::option::of(policy_store()),
        prop::option::of(commitment()),
        prop::option::of(signer_location()),
        prop::option::of(prop::collection::vec(filled_text(), 1..4)),
        0..3u8,
    );
    (basics, attributes).prop_map(
        |(
            (attached, content, signing_time, signer, pss, digest),
            (
                mime_type,
                hints,
                identifier,
                reference,
                policy,
                store,
                commitment,
                location,
                roles,
                certificates,
            ),
        )| Case {
            attached,
            content,
            signing_time,
            signer,
            pss,
            digest: if signer == P521 && SHORT_DIGESTS.contains(&digest) {
                digest + 1
            } else {
                digest
            },
            mime_type,
            hints,
            identifier,
            reference,
            store: store.filter(|store| policy.as_ref().is_some_and(|p| admits(p, store))),
            policy,
            commitment,
            location,
            roles,
            certificates,
        },
    )
}

/// A case without what a countersignature cannot carry, nor a policy store.
pub(crate) fn countersigner() -> impl Strategy<Value = Case> {
    case().prop_map(|case| Case {
        mime_type: None,
        hints: None,
        store: None,
        ..case
    })
}
