//! Signing in two phases: the inner signature's data to sign, then the container rewritten with
//! its signature file.

use rand_core::CryptoRng;

use super::list::NAMESPACE;
use super::{AsicError, Container, Form, SignatureKind, names};
use crate::cades::{self, Content};
use crate::time_stamp::{TimeStampRequest, TimeStampToken};
use crate::xades::{self, Detached, Root};
use crate::{
    Certificate, DataToSign, DigestAlgorithm, Error, ObjectIdentifier, SignatureAlgorithm,
    SignatureValue, SigningTime,
};

/// The MIME type of a data object whose container does not give one.
pub(super) const UNKNOWN_MIME_TYPE: &str = "application/octet-stream";

/// The root of a XAdES signature file (EN 319 162-1, A.5).
pub(super) const ROOT: &str = "asic:XAdESSignatures";

/// A signature inside a signature file of a container.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Target {
    /// A signer of a CAdES signature file, countersignatures included, by its signature value,
    /// which later signatures and time stamps do not move.
    Cades(Vec<u8>),
    /// The `Id` of a signature in a XAdES signature file.
    Xades(String),
}

#[derive(Debug, Clone)]
pub(super) enum Inner {
    /// With the signature values of the signers already in its file.
    Cades(Box<cades::PendingSignature>, Vec<Vec<u8>>),
    Xades(xades::PendingSignature),
}

/// Phase 1 done: the inner signature's data to sign, and the container it goes into.
#[derive(Debug, Clone)]
pub struct PendingSignature {
    pub(super) container: Container,
    pub(super) file: String,
    pub(super) inner: Inner,
    pub(super) signing_time: SigningTime,
}

impl PendingSignature {
    /// The data to sign, one signature value each.
    #[must_use]
    pub fn data_to_sign(&self) -> &[DataToSign] {
        match &self.inner {
            Inner::Cades(pending, _) => pending.data_to_sign(),
            Inner::Xades(pending) => pending.data_to_sign(),
        }
    }

    /// The request to time-stamp the data objects a XAdES signature covers, under `policy` if
    /// given; a CAdES signature takes its token in [`cades::Options::content_time_stamp`].
    ///
    /// # Errors
    /// [`AsicError::CadesContentTimeStamp`] for CAdES, and those of
    /// [`xades::PendingSignature::content_time_stamp_request`].
    pub fn content_time_stamp_request(
        &self,
        algorithm: DigestAlgorithm,
        policy: Option<ObjectIdentifier>,
        rng: &mut impl CryptoRng,
    ) -> Result<TimeStampRequest, Error> {
        match &self.inner {
            Inner::Cades(..) => Err(AsicError::CadesContentTimeStamp.into()),
            Inner::Xades(pending) => pending.content_time_stamp_request(algorithm, policy, rng),
        }
    }

    /// Adds an `AllDataObjectsTimeStamp` to a XAdES signature, which changes the data to sign.
    ///
    /// # Errors
    /// [`AsicError::CadesContentTimeStamp`] for CAdES, and those of
    /// [`xades::PendingSignature::content_time_stamp`].
    pub fn content_time_stamp(mut self, token: &TimeStampToken) -> Result<Self, Error> {
        self.inner = match self.inner {
            Inner::Cades(..) => return Err(AsicError::CadesContentTimeStamp.into()),
            Inner::Xades(pending) => Inner::Xades(pending.content_time_stamp(token)?),
        };
        Ok(self)
    }

    /// Phase 2: the whole container with the signature file written, and where the new
    /// signature is in it.
    ///
    /// The entries are dated with the signing time, so the same inputs give the same bytes.
    ///
    /// # Errors
    /// Those of the inner `complete`, and [`ZipError::NameTooLong`](super::ZipError::NameTooLong).
    pub fn complete(mut self, values: &[SignatureValue]) -> Result<(Vec<u8>, Target), Error> {
        let (signature, target) = match self.inner {
            Inner::Cades(pending, earlier) => {
                let signature = (*pending).complete(values)?;
                let value = new_signer(&signature, earlier)?;
                (signature, Target::Cades(value))
            }
            Inner::Xades(pending) => {
                let id = pending.id().to_owned();
                (pending.complete(values)?, Target::Xades(id))
            }
        };
        self.container.put(&self.file, signature);
        Ok((self.container.write(self.signing_time.date_time())?, target))
    }
}

impl Container {
    /// Phase 1 of the CAdES B-B of an unsigned ASiC-S, in `META-INF/signature.p7s`.
    ///
    /// `options` are those of [`cades::sign`]; the container makes the signature detached over
    /// its data object, with the data object's MIME type in `mime-type`.
    ///
    /// # Errors
    /// - [`AsicError::WrongForm`] in an ASiC-E, [`AsicError::TimeStamped`] if the ASiC-S holds a
    ///   time stamp, and [`AsicError::AlreadySigned`] if it has a signature file.
    /// - [`AsicError::NotOneDataObject`] if it does not hold one data object.
    /// - [`AsicError::MimeTypeMismatch`] if `options` give another MIME type.
    /// - [`AsicError::Covered`] if a signature or time stamp covers a `mimetype` that is not
    ///   the ETSI media type.
    /// - Those of [`cades::sign`].
    pub fn sign_cades(
        &self,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &cades::Options,
    ) -> Result<PendingSignature, Error> {
        if self.form != Form::Simple {
            return Err(AsicError::WrongForm {
                operation: "a cades signature of an asic-e",
            }
            .into());
        }
        let data_object = self.unsigned_data_object()?;
        self.check_rewrite(names::CADES_S)?;
        let mime_type = cades_mime_type(
            self.media_types.get(&data_object.name).map(String::as_str),
            options,
        )?;
        let inner = cades::sign(
            Content::Detached(&data_object.content),
            certificate,
            algorithm,
            signing_time,
            &options.clone().mime_type(mime_type),
        )?;
        Ok(PendingSignature {
            container: self.clone(),
            file: names::CADES_S.to_owned(),
            inner: Inner::Cades(Box::new(inner), Vec::new()),
            signing_time,
        })
    }
}

impl Container {
    /// Phase 1 of a XAdES B-B over `data_objects`, in a new signature file under
    /// `asic:XAdESSignatures`: `META-INF/signatures.xml` in an unsigned ASiC-S, whose one data
    /// object it must name, and the first free `META-INF/signatures<n>.xml` in an ASiC-E.
    ///
    /// `options` are those of [`xades::sign_detached`]; the container references each data object
    /// by its name, percent-encoded (RFC 3986), with its `DataObjectFormat`.
    ///
    /// # Errors
    /// - [`AsicError::NotExclusive`] if `options` choose another signature canonicalization, and
    ///   [`Error::InsertionPointNotSupported`] if they give an insertion point.
    /// - [`AsicError::NoDataObjects`], [`AsicError::UnknownDataObject`] or
    ///   [`AsicError::RepeatedDataObject`] if `data_objects` is empty, names one the container
    ///   lacks or one twice.
    /// - [`AsicError::TimeStamped`] if the ASiC-S holds a time stamp, and
    ///   [`AsicError::AlreadySigned`] if it has a signature file.
    /// - [`AsicError::NotOneDataObject`] if it does not hold one data object.
    /// - [`AsicError::Covered`] if a signature or time stamp covers a `mimetype` that is not
    ///   the ETSI media type.
    /// - Those of [`xades::sign_detached`].
    pub fn sign_xades(
        &self,
        data_objects: &[&str],
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &xades::Options,
    ) -> Result<PendingSignature, Error> {
        if !options.is_exclusive() {
            return Err(AsicError::NotExclusive.into());
        }
        if data_objects.is_empty() {
            return Err(AsicError::NoDataObjects.into());
        }
        let mut signed = Vec::with_capacity(data_objects.len());
        for (i, &name) in data_objects.iter().enumerate() {
            if data_objects[..i].contains(&name) {
                return Err(AsicError::RepeatedDataObject {
                    name: name.to_owned(),
                }
                .into());
            }
            let entry = self
                .data_object_entries()
                .find(|e| e.name == name)
                .ok_or_else(|| AsicError::UnknownDataObject {
                    name: name.to_owned(),
                })?;
            let mime_type = self
                .media_types
                .get(name)
                .map_or(UNKNOWN_MIME_TYPE, String::as_str);
            signed.push((names::to_uri(name), mime_type, &entry.content));
        }
        let file = match self.form {
            Form::Simple => {
                self.unsigned_data_object()?;
                names::XADES_S.to_owned()
            }
            Form::Extended => names::next_xades(self.entries.iter().map(|e| e.name.as_str())),
        };
        self.check_rewrite(&file)?;
        let references: Vec<Detached> = signed
            .iter()
            .map(|(uri, mime_type, content)| Detached::from_bytes(uri, mime_type, content))
            .collect();
        let inner = xades::sign_detached_in_root(
            Root::in_namespace(ROOT, NAMESPACE),
            &references,
            certificate,
            algorithm,
            signing_time,
            options,
        )?;
        self.check_new_ids(&file, &inner)?;
        Ok(PendingSignature {
            container: self.clone(),
            file,
            inner: Inner::Xades(inner),
            signing_time,
        })
    }

    /// Refuses `inner` if an `Id` of it is one of another signature file.
    fn check_new_ids(&self, file: &str, inner: &xades::PendingSignature) -> Result<(), AsicError> {
        let others: Vec<String> = self
            .signature_files()
            .iter()
            .filter(|f| f.kind() == SignatureKind::Xades && f.name() != file)
            .flat_map(|f| xades::ids_of(f.bytes()))
            .collect();
        match inner
            .element_ids()
            .into_iter()
            .find(|id| others.contains(id))
        {
            Some(id) => Err(AsicError::RepeatedId { id }),
            None => Ok(()),
        }
    }

    /// The one data object of an ASiC-S without a signature file.
    fn unsigned_data_object(&self) -> Result<&crate::zip::Entry, AsicError> {
        let files = self.signature_files();
        if files.iter().any(|f| f.kind() == SignatureKind::TimeStamp) {
            return Err(AsicError::TimeStamped);
        }
        if !files.is_empty() {
            return Err(AsicError::AlreadySigned);
        }
        match self.data_object_entries().collect::<Vec<_>>()[..] {
            [data_object] => Ok(data_object),
            _ => Err(AsicError::NotOneDataObject),
        }
    }
}

/// The MIME type a CAdES signature writes for a data object of type `known`, if known.
pub(super) fn cades_mime_type<'a>(
    known: Option<&'a str>,
    options: &'a cades::Options,
) -> Result<&'a str, AsicError> {
    match (known, options.chosen_mime_type()) {
        (Some(known), Some(chosen)) if !known.eq_ignore_ascii_case(chosen) => {
            Err(AsicError::MimeTypeMismatch {
                options: chosen.to_owned(),
                data_object: known.to_owned(),
            })
        }
        (Some(known), _) => Ok(known),
        (None, chosen) => Ok(chosen.unwrap_or(UNKNOWN_MIME_TYPE)),
    }
}

/// The signature value of the one signer of `signature` whose value is not among `earlier`.
fn new_signer(signature: &[u8], mut earlier: Vec<Vec<u8>>) -> Result<Vec<u8>, Error> {
    let decoded = cades::decode(signature)?;
    let mut new = Vec::new();
    for signer in decoded.signers() {
        match earlier.iter().position(|v| v == signer.signature_value()) {
            Some(found) => {
                earlier.swap_remove(found);
            }
            None => new = signer.signature_value().to_vec(),
        }
    }
    Ok(new)
}

impl crate::Pending for PendingSignature {
    type Output = (Vec<u8>, Target);

    fn data_to_sign(&self) -> &[DataToSign] {
        PendingSignature::data_to_sign(self)
    }

    fn complete(self, values: &[SignatureValue]) -> Result<(Vec<u8>, Target), Error> {
        PendingSignature::complete(self, values)
    }
}
