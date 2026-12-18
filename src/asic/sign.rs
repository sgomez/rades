//! Signing in two phases: the inner CAdES or XAdES signature, then the container rewritten.

use super::{AsicError, Container, DataObject, Form, NAMESPACE, SignatureKind, manifest, names};
use crate::cades::{self, Content};
use crate::xades::{self, Detached, Root};
use crate::zip::DosTime;
use rand_core::CryptoRng;

use crate::time_stamp::{TimeStampRequest, TimeStampToken};
use crate::{
    Certificate, DataToSign, DigestAlgorithm, Error, ObjectIdentifier, SignatureAlgorithm,
    SignatureValue, SigningTime, xml,
};

const ROOT: &str = "asic:XAdESSignatures";
const UNKNOWN_MIME_TYPE: &str = "application/octet-stream";

#[derive(Debug, Clone)]
enum Inner {
    Cades(Box<cades::PendingSignature>),
    Xades(xades::PendingSignature),
}

/// Phase 1 done: the inner signature's data to sign, and the container it goes into.
#[derive(Debug, Clone)]
pub struct PendingSignature {
    container: Container,
    file: String,
    inner: Inner,
    time: DosTime,
}

impl PendingSignature {
    fn new(container: &Container, file: &str, inner: Inner, time: SigningTime) -> Self {
        Self {
            container: container.clone(),
            file: file.to_owned(),
            inner,
            time: DosTime::from_xml(&time.to_xml()),
        }
    }

    /// The data to sign, one signature value each.
    #[must_use]
    pub fn data_to_sign(&self) -> &[DataToSign] {
        match &self.inner {
            Inner::Cades(pending) => pending.data_to_sign(),
            Inner::Xades(pending) => pending.data_to_sign(),
        }
    }

    /// The request to time-stamp the data objects a XAdES signature covers, under `policy` if
    /// given; a CAdES one takes its token in [`cades::Options::content_time_stamp`].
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
            Inner::Cades(_) => Err(AsicError::CadesContentTimeStamp.into()),
            Inner::Xades(pending) => pending.content_time_stamp_request(algorithm, policy, rng),
        }
    }

    /// Adds an `AllDataObjectsTimeStamp` with `token` to a XAdES signature, which changes the
    /// data to sign.
    ///
    /// # Errors
    /// [`AsicError::CadesContentTimeStamp`] for CAdES, and those of
    /// [`xades::PendingSignature::content_time_stamp`].
    pub fn content_time_stamp(mut self, token: &TimeStampToken) -> Result<Self, Error> {
        self.inner = match self.inner {
            Inner::Cades(_) => return Err(AsicError::CadesContentTimeStamp.into()),
            Inner::Xades(pending) => Inner::Xades(pending.content_time_stamp(token)?),
        };
        Ok(self)
    }

    /// Phase 2: the whole container with the signature file written.
    ///
    /// # Errors
    /// Those of the inner `complete`, and [`ZipError::TooLarge`](super::ZipError::TooLarge).
    pub fn complete(mut self, values: &[SignatureValue]) -> Result<Vec<u8>, Error> {
        let signature = match self.inner {
            Inner::Cades(pending) => (*pending).complete(values)?,
            Inner::Xades(pending) => pending.complete(values)?,
        };
        self.container.put(&self.file, signature);
        self.container.write(Some(self.time))
    }
}

fn asic_root() -> Root<'static> {
    Root::in_namespace(ROOT, NAMESPACE)
}

impl Container {
    /// Phase 1 of the CAdES B-B of an unsigned ASiC-S, `META-INF/signature.p7s`, detached over
    /// its data object; `options` is taken whole.
    ///
    /// # Errors
    /// - [`AsicError::WrongForm`] in an ASiC-E, and [`AsicError::AlreadySigned`] if the ASiC-S
    ///   has a signature file.
    /// - [`AsicError::NotOneDataObject`] if it does not hold one data object.
    /// - Those of [`cades::sign`].
    pub fn sign_cades(
        &self,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &cades::Options,
    ) -> Result<PendingSignature, Error> {
        self.require(Form::Simple, "a cades signature of an asic-e")?;
        self.unsigned()?;
        let content = self.only_data_object()?;
        let inner = cades::sign(
            Content::Detached(content),
            certificate,
            algorithm,
            signing_time,
            options,
        )?;
        Ok(PendingSignature::new(
            self,
            names::CADES_S,
            Inner::Cades(Box::new(inner)),
            signing_time,
        ))
    }

    /// Phase 1 of a CAdES B-B co-signature in the signature file `file` of an ASiC-S (O-06).
    ///
    /// # Errors
    /// - [`AsicError::WrongForm`] in an ASiC-E.
    /// - [`AsicError::UnknownSignatureFile`] or [`AsicError::WrongSignatureFile`] if `file` is
    ///   not a CAdES signature file of the container.
    /// - Those of [`cades::co_sign`].
    pub fn co_sign_cades(
        &self,
        file: &str,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &cades::Options,
    ) -> Result<PendingSignature, Error> {
        self.require(Form::Simple, "co-signing a cades asic-e")?;
        let signature = self.file_of(file, SignatureKind::Cades)?;
        let content = self.only_data_object()?;
        let inner = cades::co_sign(
            signature,
            Some(Content::Detached(content)),
            certificate,
            algorithm,
            signing_time,
            options,
        )?;
        Ok(PendingSignature::new(
            self,
            file,
            Inner::Cades(Box::new(inner)),
            signing_time,
        ))
    }

    /// Phase 1 of a XAdES B-B over `data_objects`, in a new signature file rooted in
    /// `asic:XAdESSignatures`: `META-INF/signatures.xml` in an unsigned ASiC-S, the first free
    /// `META-INF/signatures<n>.xml` in an ASiC-E (O-06).
    ///
    /// Each data object has a reference, its name percent-encoded, and a `DataObjectFormat`.
    ///
    /// # Errors
    /// - [`AsicError::NoDataObjects`] or [`AsicError::UnknownDataObject`] if `data_objects` is
    ///   empty or names one the container lacks; in an ASiC-S it must name its one.
    /// - [`AsicError::AlreadySigned`] in a signed ASiC-S.
    /// - [`AsicError::NotExclusive`] if the options choose another canonicalization.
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
        let file = match self.form {
            Form::Simple => {
                self.unsigned()?;
                self.only_data_object()?;
                names::XADES_S.to_owned()
            }
            Form::Extended => names::next_xades(self.entries.iter().map(|e| e.name.as_str())),
        };
        let mut owned = Vec::new();
        for &name in data_objects {
            let entry = self
                .entry(name)
                .filter(|e| !names::is_meta_inf(&e.name) && !e.is_directory())
                .ok_or_else(|| AsicError::UnknownDataObject {
                    name: name.to_owned(),
                })?;
            owned.push((names::to_uri(name), self.mime_type(name), &entry.content));
        }
        let references: Vec<Detached> = owned
            .iter()
            .map(|(uri, mime, content)| Detached::from_bytes(uri, mime, content))
            .collect();
        let inner = xades::sign_detached_in_root(
            asic_root(),
            &references,
            certificate,
            algorithm,
            signing_time,
            options,
        )?;
        Ok(PendingSignature::new(
            self,
            &file,
            Inner::Xades(inner),
            signing_time,
        ))
    }

    /// Phase 1 of a XAdES B-B co-signature inside the signature file `file` of an ASiC-S, over
    /// the same data object (O-06).
    ///
    /// # Errors
    /// - [`AsicError::WrongForm`] in an ASiC-E, where [`Container::sign_xades`] adds a file.
    /// - [`AsicError::UnknownSignatureFile`] or [`AsicError::WrongSignatureFile`] if `file` is
    ///   not a XAdES signature file of the container.
    /// - [`AsicError::NotExclusive`] if the options choose another canonicalization.
    /// - Those of [`xades::Document::co_sign_detached`].
    pub fn co_sign_xades(
        &self,
        file: &str,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &xades::Options,
    ) -> Result<PendingSignature, Error> {
        self.require(
            Form::Simple,
            "co-signing inside a signature file of an asic-e",
        )?;
        if !options.is_exclusive() {
            return Err(AsicError::NotExclusive.into());
        }
        let signature = self.file_of(file, SignatureKind::Xades)?;
        let content = self.only_data_object()?;
        let name = self.data_object_names()[0];
        let document = xades::Document::open(signature)?;
        let uri = document
            .signatures()
            .first()
            .and_then(|s| {
                s.references()
                    .iter()
                    .filter_map(xades::Reference::uri)
                    .find(|uri| names::from_uri(uri).as_deref() == Some(name))
            })
            .map_or_else(|| names::to_uri(name), str::to_owned);
        let mime = self
            .media_types
            .get(name)
            .cloned()
            .or_else(|| first_mime_type(signature))
            .unwrap_or_else(|| UNKNOWN_MIME_TYPE.to_owned());
        let inner = document.co_sign_detached(
            asic_root(),
            &[Detached::from_bytes(&uri, &mime, content)],
            certificate,
            algorithm,
            signing_time,
            options,
        )?;
        Ok(PendingSignature::new(
            self,
            file,
            Inner::Xades(inner),
            signing_time,
        ))
    }

    /// Adds data objects to an ASiC-E and lists them in its `manifest.xml`, so that a new
    /// signature file can cover them.
    ///
    /// # Errors
    /// - [`AsicError::WrongForm`] in an ASiC-S.
    /// - [`AsicError::ManifestSigned`] if a signature covers `manifest.xml`.
    /// - [`AsicError::InvalidName`] or [`AsicError::RepeatedName`] for a bad or taken name.
    pub fn add_data_objects(&mut self, data_objects: Vec<DataObject>) -> Result<(), Error> {
        self.require(Form::Extended, "adding a data object to an asic-s")?;
        if self.manifest_signed() {
            return Err(AsicError::ManifestSigned.into());
        }
        let added: Vec<(String, String)> = data_objects
            .iter()
            .map(|o| (o.name.clone(), o.mime_type.clone()))
            .collect();
        self.insert(data_objects)?;
        let manifest = match self.entry(names::MANIFEST) {
            Some(entry) => {
                let added: Vec<(&str, &str)> = added
                    .iter()
                    .map(|(n, m)| (n.as_str(), m.as_str()))
                    .collect();
                manifest::with_entries(&entry.content, &added)?
            }
            None => manifest::new(self.mimetype(), self.listed_media_types()),
        };
        self.put(names::MANIFEST, manifest);
        Ok(())
    }

    fn unsigned(&self) -> Result<(), AsicError> {
        if self.signature_files().is_empty() {
            Ok(())
        } else {
            Err(AsicError::AlreadySigned)
        }
    }

    fn only_data_object(&self) -> Result<&[u8], AsicError> {
        match self.data_object_names()[..] {
            [name] => Ok(&self.entry(name).expect("listed").content),
            _ => Err(AsicError::NotOneDataObject),
        }
    }

    /// The bytes of the signature file `name`, which must hold `kind`.
    pub(super) fn file_of(&self, name: &str, kind: SignatureKind) -> Result<&[u8], Error> {
        let file = self.signature_file(name)?;
        if file.kind() != kind {
            return Err(AsicError::WrongSignatureFile {
                name: name.to_owned(),
            }
            .into());
        }
        Ok(&self.entry(name).expect("listed").content)
    }

    fn mime_type(&self, name: &str) -> String {
        self.media_types
            .get(name)
            .cloned()
            .unwrap_or_else(|| UNKNOWN_MIME_TYPE.to_owned())
    }
}

/// The first `MimeType` of a `DataObjectFormat` in a XAdES file.
fn first_mime_type(bytes: &[u8]) -> Option<String> {
    let document = xml::Document::parse(bytes).ok()?;
    document
        .elements()
        .find(|&e| document.element(e).is_some_and(|e| e.local == "MimeType"))
        .map(|e| document.text_content(e).trim().to_owned())
        .filter(|m| !m.is_empty())
}
