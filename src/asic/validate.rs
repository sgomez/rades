//! Basic validation of the signature files of a container.

mod manifests;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::iter;

use self::manifests::{Files, FindingsLeft};
use super::list::xades_uris;
use super::{Container, Form, SignatureFile, SignatureKind, names};
use crate::jades::Reference;
use crate::validation::{
    Chains, ContainerReport, Context, Digested, FileReport, FindingKind, FormatFault, InputContext,
    SignatureFileReport, SignedObject, ValidationReport, certificates_of_other, judge_other,
    judge_token,
};
use crate::{Error, xades};

/// What the XAdES files of a container share.
struct Shared<'a> {
    /// The data objects by name.
    objects: HashMap<&'a str, &'a [u8]>,
    /// One limit for all, which would otherwise grow with the number of files.
    work: xades::Work,
}

impl Container {
    /// Validates each signature file at the time of `context`: in an ASiC-S, CAdES and time stamps
    /// over the data object; in an ASiC-E, CAdES and time stamps over the `ASiCManifest` whose
    /// `SigReference` names them, and each digest of that manifest over the file it references; and
    /// XAdES over the data objects its references name. The content and documents `context` gives are ignored.
    ///
    /// A file of the manifest that is altered, missing or outside the container is a finding of
    /// every signer, but not of its countersignatures, or of the time stamp, and
    /// [`manifests`](SignatureFileReport::manifests) has the result of each. A data object that no
    /// signature covers is no finding: its [`covered_by`](super::DataObjectEntry::covered_by) is
    /// empty.
    ///
    /// A manifest that does not conform, or lists one file twice, is a format failure, and what can be
    /// read of it is still checked. So is a file that several manifests name: each signer is judged
    /// over the one whose digest it carries, and a time stamp over the one its imprint matches, or
    /// over the first if none does.
    ///
    /// A digest algorithm of the manifest that is weak now, or that rades does not compute, is a
    /// finding too, once however many references use it; those of the latter are
    /// [`NotChecked`](crate::validation::DigestCheck::NotChecked). The findings of all the manifests
    /// are limited for the whole container: a signer past the limit has
    /// [`WorkLimitReached`](FindingKind::WorkLimitReached) over the content instead of those of its
    /// manifest.
    ///
    /// Not judged yet: an `ASiCArchiveManifest`. A time stamp that only one of those names has
    /// [`SignedDataNotFound`](FindingKind::SignedDataNotFound) over the content.
    ///
    /// # Errors
    /// Those of [`cades::decode`](crate::cades::decode) and
    /// [`xades::Document::open`](crate::xades::Document::open), for a file that cannot be read.
    pub fn validate(&self, context: &Context<'_>) -> Result<ContainerReport, Error> {
        let chains = Chains::new(context);
        let context = &InputContext::new(context, &chains);
        let mut objects = self.data_object_entries();
        let signed = match (self.form, objects.next(), objects.next()) {
            (Form::Simple, Some(object), None) => Some(Digested::new(&object.content)),
            _ => None,
        };
        let files = Files::of(self);
        let signature_files = self.signature_files();
        let shared = self.shared(&signature_files);
        let naming = match self.form {
            Form::Simple => HashMap::new(),
            Form::Extended => manifests::naming(&files, &signature_files),
        };
        let archived = match self.form {
            Form::Simple => HashSet::new(),
            Form::Extended => manifests::named_by_archive(&files),
        };
        let mut left = FindingsLeft::default();
        let entries = signature_files.iter().filter_map(|file| {
            let naming = naming.get(file.name()).map_or(&[][..], Vec::as_slice);
            let manifests = match file.kind() {
                SignatureKind::Cades | SignatureKind::TimeStamp => {
                    naming.iter().map(|m| m.coverage(&files)).collect()
                }
                _ => Vec::new(),
            };
            let missing = (self.form == Form::Extended && naming.is_empty()).then(|| {
                context.finding(FindingKind::FormatFailure {
                    fault: FormatFault::MissingAsicManifest,
                })
            });
            let report = match file.kind() {
                SignatureKind::Cades => file.cades().map(|decoded| {
                    let mut report = match self.form {
                        Form::Simple => {
                            decoded.validate_over(iter::repeat(signed.as_ref()), context)
                        }
                        Form::Extended => manifests::validate_cades(
                            &decoded, naming, &manifests, &mut left, context,
                        ),
                    };
                    if let Some(finding) = &missing {
                        report.add_to_signatures(finding);
                    }
                    FileReport::Cades(report)
                }),
                SignatureKind::TimeStamp => {
                    let token = file.time_stamp().ok();
                    let carried = context.pool(|| match &token {
                        Some(token) => token.certificates().to_vec(),
                        None => certificates_of_other(file.bytes()),
                    });
                    let context = &context.carrying(&carried);
                    let mut report = match self.form {
                        Form::Simple => match &token {
                            Some(token) => {
                                let object = SignedObject::Content;
                                judge_token(token, &object, signed.as_ref(), context)
                            }
                            None => judge_other(file.bytes(), context),
                        },
                        Form::Extended => manifests::validate_time_stamp(
                            token.as_ref(),
                            file.bytes(),
                            naming,
                            &manifests,
                            &mut left,
                            context,
                        ),
                    };
                    if let Some(finding) = missing.filter(|_| !archived.contains(file.name())) {
                        report.amend(|findings| findings.push(finding));
                    }
                    Ok(FileReport::TimeStamp(report))
                }
                SignatureKind::Xades => {
                    let report = self.validate_xades(file, &shared, context);
                    report.map(FileReport::Xades)
                }
                SignatureKind::AsicManifest => return None,
            };
            Some(report.map(|report| SignatureFileReport::new(file.name(), manifests, report)))
        });
        let files = entries.collect::<Result<_, _>>()?;
        Ok(ContainerReport::new(files, context))
    }

    /// What the XAdES files among `files` share.
    fn shared(&self, files: &[SignatureFile<'_>]) -> Shared<'_> {
        let objects = self.data_object_entries();
        let objects: HashMap<_, _> = objects
            .map(|e| (e.name.as_str(), e.content.as_slice()))
            .collect();
        let xades = files.iter().filter(|f| f.kind() == SignatureKind::Xades);
        let signed = xades.map(|file| file.bytes().len()).sum();
        let given = objects.values().map(|content| content.len()).sum();
        Shared {
            objects,
            work: xades::Work::of(signed, given),
        }
    }

    /// The report of a XAdES file, each URI that names a data object standing for its content.
    fn validate_xades(
        &self,
        file: &SignatureFile<'_>,
        shared: &Shared<'_>,
        context: &InputContext<'_>,
    ) -> Result<ValidationReport, Error> {
        let document = file.xades()?;
        let uris = xades_uris(file.bytes());
        let references: Vec<_> = uris
            .iter()
            .filter_map(|uri| {
                let bytes = shared.objects.get(names::from_uri(uri)?.as_str())?;
                Some(Reference::new(uri, bytes))
            })
            .collect();
        let context = context.with_references(&references);
        let mut report = document.validate_within(&context, &shared.work);
        if self.form == Form::Extended && self.entry(names::MANIFEST).is_none() {
            let fault = FormatFault::MissingManifest;
            report.add_to_signatures(&context.finding(FindingKind::FormatFailure { fault }));
        }
        Ok(report)
    }
}
