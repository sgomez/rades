//! The `FacturaE` recipe: a baseline B-B signature with what policy v3.1 fixes already decided.

use super::{Canonicalization, Document, EnvelopedForm, Options, PendingSignature};
use crate::{
    Certificate, DigestAlgorithm, Error, ExplicitPolicy, SignatureAlgorithm, SignerAttributesV2,
    SigningTime,
};

/// The signer's role in a `FacturaE` invoice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FacturaeRole {
    /// The invoice's issuer, written as `emisor`.
    Supplier,
    /// The invoice's recipient, written as `receptor`.
    Customer,
    /// A party other than issuer and recipient, written as `tercero`.
    ThirdParty,
}

impl FacturaeRole {
    fn claimed(self) -> &'static str {
        match self {
            Self::Supplier => "emisor",
            Self::Customer => "receptor",
            Self::ThirdParty => "tercero",
        }
    }
}

/// Options of the `FacturaE` recipe; its only setting is the signer's role.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FacturaeOptions {
    role: Option<FacturaeRole>,
}

impl FacturaeOptions {
    /// Writes the signer's role in `SignerRoleV2`; without one, none is written.
    #[must_use]
    pub fn signer_role(mut self, role: FacturaeRole) -> Self {
        self.role = Some(role);
        self
    }

    fn options(&self) -> Options {
        let options = Options::default()
            .signature_canonicalization(Canonicalization::Inclusive10)
            .content_canonicalization(Canonicalization::Inclusive10)
            .sign_key_info(true)
            .signature_policy(ExplicitPolicy::facturae_v3_1());
        match self.role {
            Some(role) => {
                options.signer_attributes(SignerAttributesV2::claimed_roles([role.claimed()]))
            }
            None => options,
        }
    }
}

impl Document {
    /// Phase 1 of a `FacturaE` invoice signature: a B-B signature of the whole invoice in the
    /// [`EnvelopedForm::Alone`] form, as the last child of its root, under
    /// [`ExplicitPolicy::facturae_v3_1`].
    ///
    /// Inclusive C14N 1.0 canonicalizes `ds:SignedInfo` and every reference; the `ds:KeyInfo` is
    /// signed, and the invoice's `DataObjectFormat` is `text/xml`. Phase 2 is
    /// [`PendingSignature::complete`].
    ///
    /// B-T is the ordinary augmentation, with no entry point of its own:
    /// [`Document::signature_time_stamp_request`] and [`Document::add_signature_time_stamp`],
    /// passing [`Canonicalization::Inclusive10`] for the time stamp, as the recipe canonicalizes
    /// everything else. `FACe`'s list of accepted signatures does not include B-T, and neither `VALIDe`
    /// nor `FACe` has been tried with it. X-L is not offered.
    ///
    /// The policy describes no countersignature, and a co-signature is refused by
    /// [`Document::co_sign_enveloped`], since the form is `Alone`. [`Document::countersign`] is not
    /// blocked: it is ordinary XAdES, and the recipe governs only the signature it creates.
    ///
    /// # Errors
    /// - [`Error::NotFacturae`] if the root is not `Facturae` of version 3.2, 3.2.1 or 3.2.2.
    /// - [`Error::FacturaeVersionRefused`] if it is of version 3.0 or 3.1.
    /// - [`Error::FacturaeAlgorithm`] if `algorithm` is not RSA PKCS#1 v1.5 or ECDSA with SHA-256,
    ///   SHA-384 or SHA-512.
    /// - The errors of [`Document::sign_enveloped`].
    pub fn sign_facturae(
        &self,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &FacturaeOptions,
    ) -> Result<PendingSignature, Error> {
        self.check_invoice()?;
        if !signs_with(algorithm) {
            return Err(Error::FacturaeAlgorithm { algorithm });
        }
        self.sign_enveloped(
            EnvelopedForm::Alone,
            "text/xml",
            certificate,
            algorithm,
            signing_time,
            &options.options(),
        )
    }
}

fn signs_with(algorithm: SignatureAlgorithm) -> bool {
    matches!(
        algorithm,
        SignatureAlgorithm::RsaPkcs1v15(digest) | SignatureAlgorithm::Ecdsa(digest)
            if matches!(
                digest,
                DigestAlgorithm::Sha256 | DigestAlgorithm::Sha384 | DigestAlgorithm::Sha512
            )
    )
}

const REFUSED: [(&str, &str); 2] = [
    ("http://www.facturae.es/Facturae/2007/v3.0/Facturae", "3.0"),
    ("http://www.facturae.es/Facturae/2007/v3.1/Facturae", "3.1"),
];
const SIGNED: [&str; 3] = [
    "http://www.facturae.es/Facturae/2009/v3.2/Facturae",
    "http://www.facturae.es/Facturae/2014/v3.2.1/Facturae",
    "http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml",
];

impl Document {
    fn check_invoice(&self) -> Result<(), Error> {
        let root = self
            .xml
            .element(self.xml.root())
            .ok_or(Error::NotFacturae)?;
        let namespace = root.namespace.as_deref().unwrap_or_default();
        if root.local != "Facturae" {
            return Err(Error::NotFacturae);
        }
        if let Some((_, version)) = REFUSED.iter().find(|(uri, _)| *uri == namespace) {
            return Err(Error::FacturaeVersionRefused { version });
        }
        if SIGNED.contains(&namespace) {
            Ok(())
        } else {
            Err(Error::NotFacturae)
        }
    }
}
