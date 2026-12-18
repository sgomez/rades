//! The `FacturaE` recipe: a baseline B-B signature with what policy v3.1 fixes already decided.

use super::{Canonicalization, Document, EnvelopedForm, Options, PendingSignature};
use crate::{Certificate, Error, ExplicitPolicy, SignatureAlgorithm, SigningTime};

/// Options of the `FacturaE` recipe; none of the parts the policy fixes can be changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FacturaeOptions(Options);

impl Default for FacturaeOptions {
    fn default() -> Self {
        Self(
            Options::default()
                .signature_canonicalization(Canonicalization::Inclusive10)
                .content_canonicalization(Canonicalization::Inclusive10)
                .sign_key_info(true)
                .signature_policy(ExplicitPolicy::facturae_v3_1()),
        )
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
    /// # Errors
    /// - [`Error::NotFacturae`] if the root is not `Facturae` of version 3.2, 3.2.1 or 3.2.2.
    /// - [`Error::FacturaeVersionRefused`] if it is of version 3.0 or 3.1.
    /// - [`Error::FacturaeRsaPss`] if `algorithm` is RSA-PSS.
    /// - The errors of [`Document::sign_enveloped`].
    pub fn sign_facturae(
        &self,
        certificate: &Certificate,
        algorithm: SignatureAlgorithm,
        signing_time: SigningTime,
        options: &FacturaeOptions,
    ) -> Result<PendingSignature, Error> {
        self.check_invoice()?;
        if matches!(algorithm, SignatureAlgorithm::RsaPss(_)) {
            return Err(Error::FacturaeRsaPss);
        }
        self.sign_enveloped(
            EnvelopedForm::Alone,
            "text/xml",
            certificate,
            algorithm,
            signing_time,
            &options.0,
        )
    }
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
