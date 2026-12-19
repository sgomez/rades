//! Signing the signature values of a finished signature (EN 319 122-1, section 5.2.7).

use der::Encode;

use super::rewrite::Rewrite;
use super::{
    Options, PendingSignature, PendingSigner, Profile, Signer, decode, pending, signed_attributes,
};
use crate::ber;
use crate::{Certificate, Error, SignatureAlgorithm, SigningTime};

/// Depth of the signed attributes of a signer of the `SignedData`.
const SIGNED_ATTRIBUTES_DEPTH: usize = 5;
/// Levels from a `SignerInfo` to one of its countersignatures.
const COUNTERSIGNATURE_LEVELS: usize = 4;

/// Where a signer is in the signer tree of a [`DecodedSignature`](super::DecodedSignature).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignerPath {
    pub(super) signer: usize,
    pub(super) countersignatures: Vec<usize>,
}

impl SignerPath {
    /// The signer at this position of
    /// [`DecodedSignature::signers`](super::DecodedSignature::signers).
    #[must_use]
    pub fn signer(position: usize) -> Self {
        Self {
            signer: position,
            countersignatures: Vec::new(),
        }
    }

    /// The one at this position of its [`Signer::countersignatures`].
    #[must_use]
    pub fn countersignature(mut self, position: usize) -> Self {
        self.countersignatures.push(position);
        self
    }

    /// The signer's position and those of the countersignatures below it.
    pub(crate) fn steps(&self) -> (usize, &[usize]) {
        (self.signer, &self.countersignatures)
    }

    pub(super) fn find<'a>(&self, signers: &'a [Signer]) -> Result<&'a Signer, Error> {
        self.find_in(signers, Signer::countersignatures)
    }

    /// The node at this path of a tree whose roots are `roots`.
    pub(crate) fn find_in<'a, T>(
        &self,
        roots: &'a [T],
        countersignatures: impl Fn(&'a T) -> &'a [T],
    ) -> Result<&'a T, Error> {
        let at = |level: &'a [T], signer: usize| {
            level.get(signer).ok_or(Error::SignerNotFound {
                signer,
                signers: level.len(),
            })
        };
        self.countersignatures
            .iter()
            .try_fold(at(roots, self.signer)?, |node, &position| {
                at(countersignatures(node), position)
            })
    }
}

/// Phase 1 of a countersignature: one data to sign for each of `targets`, in that order, over
/// the signature value of the signer it names.
///
/// Targets are paths in the signer tree [`decode`](super::decode()) returns for `signature`, and
/// may be countersignatures. `certificate`, `algorithm`, `signing_time` and `options` are the
/// same for all.
///
/// The signature may come from another program and be in BER. [`PendingSignature::complete`]
/// returns all of it in DER, so its signers and countersignatures may come in another order:
/// decode it again before naming new targets. What the earlier signers signed and their signature
/// values do not change, nor do their unsigned attributes, except that a countersigned
/// countersignature carries the new one.
///
/// # What is not checked
/// The signature values it signs are not verified.
///
/// # Errors
/// - [`Error::NotInCountersignature`] if `options` has a `content-hints`, a `mime-type` or a
///   `content-time-stamp`.
/// - [`Error::MalformedSignature`] or [`Error::RejectedDigestAlgorithm`] if the signature does
///   not [decode](super::decode()).
/// - [`Error::ArchiveTimeStamp`] if it has an archive time stamp.
/// - [`Error::NoCountersignatureTarget`] if `targets` is empty, and
///   [`Error::RepeatedCountersignatureTarget`] if it names a signer twice.
/// - [`Error::SignerNotFound`] if the tree has no signer at a path.
/// - [`Error::CountersignatureTooDeep`] if rades could not decode the result.
/// - [`Error::AlgorithmMismatch`] if `algorithm` does not fit the certificate's key.
/// - Those of [`sign`](super::sign()) about the policy, the signer location and the signer
///   attributes.
pub fn countersign(
    signature: &[u8],
    targets: &[SignerPath],
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    signing_time: SigningTime,
    options: &Options,
) -> Result<PendingSignature, Error> {
    for (attribute, is_set) in [
        ("content-hints", options.content_hints.is_some()),
        ("mime-type", options.mime_type.is_some()),
        ("content-time-stamp", options.content_time_stamp.is_some()),
    ] {
        if is_set {
            return Err(Error::NotInCountersignature { attribute });
        }
    }
    let decoded = decode(signature)?;
    let signed_data = Rewrite::open(signature)?;
    if targets.is_empty() {
        return Err(Error::NoCountersignatureTarget);
    }
    let mut signers = Vec::with_capacity(targets.len());
    for (position, target) in targets.iter().enumerate() {
        if targets[..position].contains(target) {
            return Err(Error::RepeatedCountersignatureTarget);
        }
        let value = target.find(decoded.signers())?.signature_value();
        let signed_attrs = signed_attributes(
            Profile::Cades,
            algorithm.hash()?.digest(value),
            None,
            certificate,
            algorithm,
            signing_time,
            Some(options),
        )?;
        let levels = COUNTERSIGNATURE_LEVELS * (target.countersignatures.len() + 1);
        if !ber::fits(&signed_attrs.to_der()?, SIGNED_ATTRIBUTES_DEPTH + levels) {
            return Err(Error::CountersignatureTooDeep);
        }
        signers.push(PendingSigner {
            signed_attrs,
            countersigned: Some(target.clone()),
        });
    }
    pending(
        signed_data,
        signers,
        certificate,
        algorithm,
        &options.certificates,
    )
}
