//! Refusing to change a file that a signature or time stamp covers.

use super::{AsicError, Container, names};

impl Container {
    /// Refuses to write `file` and `mimetype` again if that would change one that is covered.
    pub(super) fn check_rewrite(&self, file: &str) -> Result<(), AsicError> {
        let mimetype = self.mimetype.as_ref();
        let changed = [
            self.entry(file).map(|e| e.name.as_str()),
            mimetype
                .filter(|e| e.content != self.media_type().as_bytes())
                .map(|e| e.name.as_str()),
        ];
        for name in changed.into_iter().flatten() {
            if let Some(by) = self.covering(name) {
                return Err(AsicError::Covered {
                    name: name.to_owned(),
                    by,
                });
            }
        }
        Ok(())
    }

    /// The first signature file that covers `name`, compared case-insensitively, or the manifest
    /// that lists it if that leads to no signature file.
    pub(super) fn covering(&self, name: &str) -> Option<String> {
        let files = self.signature_files();
        let signed = files.iter().map(|file| self.covered(file));
        let archives = self
            .entries
            .iter()
            .filter(|e| names::is_archive_manifest(&e.name))
            .map(|e| self.listed(&e.name, &e.content));
        signed
            .chain(archives)
            .filter_map(|covered| covered.into_iter().last())
            .find(|(_, covered)| covered.iter().any(|c| c.eq_ignore_ascii_case(name)))
            .map(|(by, _)| by.to_owned())
    }
}
