//! Adding data objects to an ASiC-E (O-06), a step of its own before signing them.

use super::create::DataObject;
use super::sign::UNKNOWN_MIME_TYPE;
use super::{AsicError, Container, Form, manifest, names};
use crate::Error;
use crate::zip::Entry;

impl Container {
    /// The container with `data_objects` added after its own, in the caller's order, and listed
    /// in `META-INF/manifest.xml`, which is made if it is missing. No signature file changes;
    /// sign the new data objects with [`Container::sign_xades`].
    ///
    /// # Errors
    /// - [`AsicError::WrongForm`] in an ASiC-S.
    /// - [`AsicError::InvalidName`] as in [`Container::new_e`].
    /// - [`AsicError::RepeatedName`] if a name is already an entry of the container or is given
    ///   twice, compared case-insensitively.
    /// - [`AsicError::ManifestSigned`] if a signature covers `manifest.xml`.
    pub fn add_data_objects(&self, data_objects: Vec<DataObject>) -> Result<Self, Error> {
        if self.form != Form::Extended {
            return Err(AsicError::WrongForm {
                operation: "adding data objects to an asic-s",
            }
            .into());
        }
        let mut taken: Vec<String> = self.entries.iter().map(|e| e.name.to_lowercase()).collect();
        for object in &data_objects {
            names::check(&object.name)?;
            let lowercase = object.name.to_lowercase();
            if taken.contains(&lowercase) {
                return Err(AsicError::RepeatedName {
                    name: object.name.clone(),
                }
                .into());
            }
            taken.push(lowercase);
        }
        let manifest_covered = self
            .signature_files()
            .iter()
            .flat_map(|file| self.covered(file))
            .any(|(_, covered)| {
                covered
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(names::MANIFEST))
            });
        if manifest_covered {
            return Err(AsicError::ManifestSigned.into());
        }

        let mut listed: Vec<(String, String)> = match self.entry(names::MANIFEST) {
            Some(entry) => manifest::entries(&entry.content),
            None => self
                .data_object_entries()
                .map(|e| {
                    let media_type = self.media_types.get(&e.name);
                    (
                        e.name.clone(),
                        media_type
                            .map_or(UNKNOWN_MIME_TYPE, String::as_str)
                            .to_owned(),
                    )
                })
                .collect(),
        };
        let mut added = self.clone();
        let at = added
            .entries
            .iter()
            .rposition(|e| !names::is_meta_inf(&e.name))
            .map_or(0, |last| last + 1);
        let new: Vec<Entry> = data_objects
            .into_iter()
            .map(|object| {
                listed.push((object.name.clone(), object.mime_type.clone()));
                added
                    .media_types
                    .insert(object.name.clone(), object.mime_type);
                Entry::new(object.name, object.content)
            })
            .collect();
        added.entries.splice(at..at, new);
        let manifest = manifest::new(listed.iter().map(|(p, t)| (p.as_str(), t.as_str())));
        added.put(names::MANIFEST, manifest);
        Ok(added)
    }
}
