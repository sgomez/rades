//! Basic validation of the signature files of a container.

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};

use super::list::xades_uris;
use super::{Container, Form, SignatureFile, SignatureKind, names};
use crate::jades::Reference;
use crate::validation::{
    ContainerReport, Context, Digested, FileReport, FindingKind, FormatFault, SignatureFileReport,
    SignedObject, ValidationReport, judge_other, judge_token,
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
    /// Validates each signature file at the time of `context`: CAdES and time stamps over the data
    /// object of an ASiC-S, XAdES over the data objects its references name. The content and
    /// documents `context` gives are ignored.
    ///
    /// The data objects of an ASiC-E with CAdES or time stamps are not checked yet.
    ///
    /// # Errors
    /// Those of [`cades::decode`](crate::cades::decode) and
    /// [`xades::Document::open`](crate::xades::Document::open), for a file that cannot be read.
    pub fn validate(&self, context: &Context<'_>) -> Result<ContainerReport, Error> {
        let mut objects = self.data_object_entries();
        let signed = match (self.form, objects.next(), objects.next()) {
            (Form::Simple, Some(object), None) => Some(Digested::new(&object.content)),
            _ => None,
        };
        let signed = signed.as_ref();
        let files = self.signature_files();
        let shared = self.shared(&files);
        let listed = self.listed(&files);
        let entries = files.iter().filter_map(|file| {
            let missing =
                (self.form == Form::Extended && !listed.contains(file.name())).then(|| {
                    context.finding(FindingKind::FormatFailure {
                        fault: FormatFault::MissingAsicManifest,
                    })
                });
            let report = match file.kind() {
                SignatureKind::Cades => file.cades().map(|decoded| {
                    let mut report = decoded.validate_over(signed, context);
                    if let Some(finding) = &missing {
                        report.add_to_signatures(finding);
                    }
                    FileReport::Cades(report)
                }),
                SignatureKind::TimeStamp => {
                    let object = SignedObject::Content;
                    let mut report = match file.time_stamp() {
                        Ok(token) => judge_token(&token, &object, signed, context),
                        Err(_) => judge_other(file.bytes(), context),
                    };
                    if let Some(finding) = missing {
                        report.add(finding);
                    }
                    Ok(FileReport::TimeStamp(report))
                }
                SignatureKind::Xades => {
                    let report = self.validate_xades(file, &shared, context);
                    report.map(FileReport::Xades)
                }
                SignatureKind::AsicManifest => return None,
            };
            Some(report.map(|report| SignatureFileReport::new(file.name(), report)))
        });
        entries.collect::<Result<_, _>>().map(ContainerReport::new)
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
        context: &Context<'_>,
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
        let context = Context::new(context.now()).detached_references(&references);
        let mut report = document.validate_within(&context, &shared.work);
        if self.form == Form::Extended && self.entry(names::MANIFEST).is_none() {
            let fault = FormatFault::MissingManifest;
            report.add_to_signatures(&context.finding(FindingKind::FormatFailure { fault }));
        }
        Ok(report)
    }

    /// The names of the files that the `ASiCManifest`s among `files` list.
    fn listed<'a>(&'a self, files: &[SignatureFile<'a>]) -> HashSet<&'a str> {
        files
            .iter()
            .filter(|f| f.kind() == SignatureKind::AsicManifest)
            .flat_map(|manifest| self.covered(manifest))
            .map(|(name, _)| name)
            .collect()
    }
}
