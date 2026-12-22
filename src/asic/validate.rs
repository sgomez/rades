//! Basic validation of the signature files of a container.

use super::{Container, Form, SignatureFile, SignatureKind};
use crate::Error;
use crate::validation::{
    ContainerReport, Context, FileReport, FindingKind, FormatFault, SignatureFileReport,
    SignedObject, judge_other, judge_token,
};

impl Container {
    /// Validates each signature file at the time of `context`, over the data object of an ASiC-S;
    /// the content `context` gives is ignored.
    ///
    /// The data objects of an ASiC-E with CAdES or time stamps are not checked yet.
    ///
    /// # Errors
    /// Those of [`cades::decode`](crate::cades::decode), for a CAdES file that cannot be read.
    pub fn validate(&self, context: &Context<'_>) -> Result<ContainerReport, Error> {
        let mut objects = self.data_object_entries();
        let signed = match (self.form, objects.next(), objects.next()) {
            (Form::Simple, Some(object), None) => Some(object.content.as_slice()),
            _ => None,
        };
        let files = self.signature_files();
        let entries = files.iter().filter_map(|file| {
            let missing = self.lacks_manifest(file, &files).then(|| {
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
                SignatureKind::Xades => Ok(FileReport::Xades),
                SignatureKind::AsicManifest => return None,
            };
            Some(report.map(|report| SignatureFileReport::new(file.name(), report)))
        });
        entries.collect::<Result<_, _>>().map(ContainerReport::new)
    }

    /// Whether `file` is in an ASiC-E and no `ASiCManifest` names it.
    fn lacks_manifest(&self, file: &SignatureFile<'_>, files: &[SignatureFile<'_>]) -> bool {
        self.form == Form::Extended
            && !files
                .iter()
                .filter(|f| f.kind() == SignatureKind::AsicManifest)
                .flat_map(|manifest| self.covered(manifest))
                .any(|(name, _)| name == file.name())
    }
}
