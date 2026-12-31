//! Co-signing an ASiC-S (O-06): one more signature inside its one signature file.

use der::Decode;
use der::asn1::Utf8StringRef;

use super::list::NAMESPACE;
use super::sign::{Inner, PendingSignature, ROOT, UNKNOWN_MIME_TYPE, cades_mime_type};
use super::{AsicError, Container, Form, SignatureKind, names};
use crate::cades::{self, Content};
use crate::cms::ID_MIME_TYPE;
use crate::xades::{self, Detached, Root};
use crate::xml;
use crate::zip::Entry;
use crate::{Certificate, Error, SignatureAlgorithm, SigningTime};

impl Container {
    /// Phase 1 of a CAdES B-B co-signature of an ASiC-S, added as one more signer to its
    /// signature file `file`.
    ///
    /// `options` are those of [`cades::co_sign`]; the container makes the signature detached over
    /// its data object, with the data object's MIME type in `mime-type`, or that of an earlier
    /// signer if the container does not give one. Only `file` and `mimetype` are written again.
    ///
    /// # Errors
    /// - [`AsicError::WrongForm`] in an ASiC-E, and [`AsicError::TimeStamped`] if the ASiC-S
    ///   holds a time stamp.
    /// - [`AsicError::UnknownSignatureFile`] if it has no signature file `file`, and
    ///   [`AsicError::WrongTarget`] if `file` is not CAdES.
    /// - [`AsicError::NotOneDataObject`] if it does not hold one data object.
    /// - [`AsicError::MimeTypeMismatch`] if `options` give another MIME type.
    /// - [`AsicError::Covered`] if a signature or time stamp covers `file`, or a `mimetype`
    ///   that is not the ETSI media type.
    /// - Those of [`cades::co_sign`].
    pub fn co_sign_cades(
        &self,
        file: &str,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &cades::Options,
    ) -> Result<PendingSignature, Error> {
        let (signature, data_object) = self.co_signed(file, SignatureKind::Cades)?;
        let decoded = cades::decode(signature)?;
        let earlier = decoded.signers().iter().find_map(|signer| {
            let value = signer.signed_attribute(ID_MIME_TYPE)?.values().first()?;
            Utf8StringRef::from_der(value).ok().map(|s| s.as_str())
        });
        let known = self
            .media_types
            .get(&data_object.name)
            .map(String::as_str)
            .or(earlier);
        let mime_type = cades_mime_type(known, options)?;
        let inner = cades::co_sign(
            signature,
            Some(Content::Detached(&data_object.content)),
            certificate,
            algorithm,
            signing_time,
            &options.clone().mime_type(mime_type),
        )?;
        let values = decoded
            .signers()
            .iter()
            .map(|s| s.signature_value().to_vec())
            .collect();
        Ok(PendingSignature {
            container: self.clone(),
            file: file.to_owned(),
            inner: Inner::Cades(Box::new(inner), values),
            signing_time,
        })
    }

    /// Phase 1 of a XAdES B-B co-signature of an ASiC-S, added last under the
    /// `asic:XAdESSignatures` root of its signature file `file`.
    ///
    /// `options` are those of [`xades::sign_detached`]; the signature references the data object
    /// by its name, percent-encoded (RFC 3986), with its `DataObjectFormat`: the MIME type the
    /// container gives, or that of an earlier signature. Earlier signatures keep their bytes, and
    /// only `file` and `mimetype` are written again.
    ///
    /// # Errors
    /// - [`AsicError::NotExclusive`] if `options` choose another signature canonicalization, and
    ///   [`Error::InsertionPointNotSupported`] if they give an insertion point.
    /// - Those of [`Container::co_sign_cades`] but for [`AsicError::MimeTypeMismatch`], with
    ///   [`AsicError::WrongTarget`] if `file` is not XAdES.
    /// - [`Error::RootMismatch`] if the root of `file` is not `asic:XAdESSignatures`.
    /// - Those of [`xades::Document::co_sign_detached`] over its earlier signatures.
    pub fn co_sign_xades(
        &self,
        file: &str,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &xades::Options,
    ) -> Result<PendingSignature, Error> {
        if !options.is_exclusive() {
            return Err(AsicError::NotExclusive.into());
        }
        let (signature, data_object) = self.co_signed(file, SignatureKind::Xades)?;
        let document = xades::Document::open(signature)?;
        let name = data_object.name.as_str();
        let earlier =
            document.detached_mime_type(|uri| names::from_uri(uri).as_deref() == Some(name));
        let mime_type = self
            .media_types
            .get(name)
            .cloned()
            .or(earlier)
            .unwrap_or_else(|| UNKNOWN_MIME_TYPE.to_owned());
        let root = asic_root(signature);
        let uri = names::to_uri(name);
        let inner = document.co_sign_detached_in_root(
            Root::in_namespace(&root, NAMESPACE),
            &[Detached::from_bytes(&uri, &mime_type, &data_object.content)],
            certificate,
            algorithm,
            signing_time,
            options,
        )?;
        Ok(PendingSignature {
            container: self.clone(),
            file: file.to_owned(),
            inner: Inner::Xades(inner),
            signing_time,
        })
    }

    /// The bytes of the signature file `file` of an ASiC-S, of kind `kind`, and its data object.
    fn co_signed(&self, file: &str, kind: SignatureKind) -> Result<(&[u8], &Entry), Error> {
        if self.form != Form::Simple {
            return Err(AsicError::WrongForm {
                operation: "a co-signature in an asic-e",
            }
            .into());
        }
        if self
            .signature_files()
            .iter()
            .any(|f| f.kind() == SignatureKind::TimeStamp)
        {
            return Err(AsicError::TimeStamped.into());
        }
        let entry = self
            .entry(file)
            .filter(|e| names::kind(&e.name).is_some())
            .ok_or_else(|| AsicError::UnknownSignatureFile {
                name: file.to_owned(),
            })?;
        if names::kind(file) != Some(kind) {
            return Err(AsicError::WrongTarget {
                name: file.to_owned(),
            }
            .into());
        }
        match self.data_object_entries().collect::<Vec<_>>()[..] {
            [data_object] => {
                self.check_rewrite(file)?;
                Ok((&entry.content, data_object))
            }
            _ => Err(AsicError::NotOneDataObject.into()),
        }
    }
}

/// The name the root of a XAdES signature file has, if `asic:XAdESSignatures` under any prefix.
fn asic_root(signature: &[u8]) -> String {
    xml::Document::parse(signature)
        .ok()
        .and_then(|d| {
            let root = d.element(d.root())?;
            (root.local == "XAdESSignatures" && root.namespace.as_deref() == Some(NAMESPACE))
                .then(|| root.qname())
        })
        .unwrap_or_else(|| ROOT.to_owned())
}
