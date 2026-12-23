//! The kinds of change.

#[cfg(test)]
mod tests;

/// What a revision did to the PDF since the one before; a fact, whether allowed or not.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Change {
    /// A signature, with its widget, its stamp in it and its `/Perms` if it certifies.
    SignatureAdded {
        /// The full name of its field.
        field: String,
        /// Whether the field came with it; otherwise it was there, empty.
        new_field: bool,
    },
    /// A signature field with no signature yet.
    SignatureFieldAdded {
        /// Its full name.
        field: String,
    },
    /// A document time stamp.
    DocumentTimeStampAdded {
        /// The full name of its field.
        field: String,
    },
    /// An earlier signature or document time stamp with anything in its dictionary, its field or its
    /// appearance changed, or another in its place.
    SignatureAltered {
        /// The full name of its field, before the change.
        field: String,
    },
    /// An earlier signature or document time stamp is gone, with its field or leaving it empty.
    SignatureRemoved {
        /// The full name of its field.
        field: String,
    },
    /// An earlier signature certifies at another level, or the `/Perms` name another one.
    CertificationAltered {
        /// The full name of its field.
        field: String,
    },
    /// An earlier signature no longer certifies, or the `/Perms` no longer name it.
    CertificationRemoved {
        /// The full name of its field.
        field: String,
    },
    /// A field that is not a signature field, filled in or with another value, with its new appearance.
    FieldFilled {
        /// Its full name.
        field: String,
    },
    /// How a field with no signature looks, where it is or whether it is seen, but not its value.
    FieldAppearanceChanged {
        /// Its full name.
        field: String,
    },
    /// A field that is not a signature field, with its widgets and any value it came with.
    FieldAdded {
        /// Its full name.
        field: String,
    },
    /// An annotation that is not the widget of a field, such as a copy of a stamp.
    AnnotationAdded {
        /// The number of its page, from 1.
        page: usize,
    },
    /// An annotation that is not the widget of a field, with anything in it changed.
    AnnotationModified {
        /// The number of its page, from 1.
        page: usize,
    },
    /// An annotation that is not the widget of a field, gone from a page that stays.
    AnnotationRemoved {
        /// The number of its page, from 1.
        page: usize,
    },
    /// JavaScript that the document runs: in the `/Names` of the catalog or in an `/A`.
    Script(Edit),
    /// An `/OpenAction`, or an `/AA` wherever it is.
    AutomaticAction(Edit),
    /// An embedded or associated file, or that of a file attachment annotation.
    Attachment(Edit),
    /// The `/OCProperties`, which say what of the optional content is seen.
    OptionalContent(Edit),
    /// The `/OutputIntents` of the document or of a page.
    OutputIntent(Edit),
    /// Validation data (`/DSS`) in a PDF that had none.
    ValidationDataAdded,
    /// Other validation data, which may have what there was and more.
    ValidationDataReplaced,
    /// The validation data is gone.
    ValidationDataRemoved,
    /// What programs update on saving.
    Routine(Routine),
    /// The structure tree or what a page says of it (`/StructParents`, `/Tabs`), along with another
    /// change that may need it.
    StructureTree,
    /// The default resources or appearance of the form or the named appearances (the `/AP` of the
    /// `/Names`), along with another change that may need them.
    FormResources,
    /// A page that was not there, or stood elsewhere among the others; also one made from a template.
    PageAdded {
        /// Its number, from 1, in this revision.
        page: usize,
    },
    /// A page that is gone, or stands elsewhere among the others.
    PageRemoved {
        /// The number that it had, from 1, in the revision before.
        page: usize,
    },
    /// A page with other content, resources, boxes or rotation, its own or inherited.
    PageAltered {
        /// Its number, from 1, in this revision.
        page: usize,
    },
    /// One that rades gives no meaning to.
    Unrecognized {
        /// The keys, and the indices from 0 of arrays, that lead to it from the catalog.
        path: Vec<String>,
    },
}

/// What a revision did with something that alters how the PDF behaves or looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Edit {
    /// It was not there.
    Added,
    /// It was there and is another.
    Modified,
    /// It is gone.
    Removed,
}

impl Change {
    /// About how many bytes it holds apart from itself.
    pub(super) fn size(&self) -> usize {
        let path = match self {
            Self::Unrecognized { path } => path.as_slice(),
            _ => &[],
        };
        let steps = path.iter().map(|step| size_of::<String>() + step.len());
        self.field().map_or(0, str::len) + steps.sum::<usize>()
    }

    /// The full name of the field that it is about, if it is about one.
    pub(super) fn field(&self) -> Option<&str> {
        match self {
            Self::SignatureAdded { field, .. }
            | Self::SignatureFieldAdded { field }
            | Self::DocumentTimeStampAdded { field }
            | Self::SignatureAltered { field }
            | Self::SignatureRemoved { field }
            | Self::CertificationAltered { field }
            | Self::CertificationRemoved { field }
            | Self::FieldFilled { field }
            | Self::FieldAppearanceChanged { field }
            | Self::FieldAdded { field } => Some(field),
            Self::AnnotationAdded { .. }
            | Self::AnnotationModified { .. }
            | Self::AnnotationRemoved { .. }
            | Self::Script(_)
            | Self::AutomaticAction(_)
            | Self::Attachment(_)
            | Self::OptionalContent(_)
            | Self::OutputIntent(_)
            | Self::ValidationDataAdded
            | Self::ValidationDataReplaced
            | Self::ValidationDataRemoved
            | Self::Routine(_)
            | Self::StructureTree
            | Self::FormResources
            | Self::PageAdded { .. }
            | Self::PageRemoved { .. }
            | Self::PageAltered { .. }
            | Self::Unrecognized { .. } => None,
        }
    }
}

/// What a save updates without a change to what the PDF shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Routine {
    /// The `/Metadata` of the document or of a page.
    Metadata,
    /// The information dictionary (`/Info`).
    Information,
    /// The `/Version` of the catalog.
    Version,
    /// The `/Extensions` of the catalog.
    Extensions,
    /// The `/PieceInfo` of the document or of a page, private to the program that wrote it.
    PieceInfo,
}
