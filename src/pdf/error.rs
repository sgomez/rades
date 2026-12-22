//! Why a PDF is refused.

use std::fmt;

/// Why rades refused a PDF.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PdfError {
    /// The file does not start with a `%PDF-` header and a version.
    NoHeader,
    /// Something other than blanks follows the last `%%EOF`, or there is none.
    NoEndOfFile,
    /// There is no `startxref` and offset right before the last `%%EOF`.
    NoStartXref,
    /// The bytes after the last revision form none, though they end as one does.
    NoRevision,
    /// There is no cross-reference section where `startxref` or `/Prev` points.
    NoXrefSection {
        /// The offset pointed to.
        offset: u64,
    },
    /// A cross-reference or object stream has a filter other than `FlateDecode` with the PNG
    /// predictors.
    UnsupportedFilter(String),
    /// A cross-reference or object stream cannot be decompressed.
    DamagedStream(&'static str),
    /// The `/Prev` entries come back to a section already read.
    XrefLoop {
        /// The offset of that section.
        offset: u64,
    },
    /// The file is encrypted and needs a password to be opened.
    PasswordNeeded,
    /// The password given opens neither as the user's nor as the owner's.
    WrongPassword,
    /// The permissions of the encrypted file do not allow the operation.
    OperationNotPermitted,
    /// The file is encrypted in a way rades does not support, which the text names.
    UnsupportedEncryption(String),
    /// The encrypted strings or data of an object cannot be decrypted.
    DamagedEncryption {
        /// The object number.
        object: u32,
    },
    /// The bytes at an offset are not what the syntax asks for.
    Syntax {
        /// Where.
        offset: usize,
        /// What was expected there.
        expected: &'static str,
    },
    /// The bytes at an offset of an object stream are not what the syntax asks for.
    StreamSyntax {
        /// The object number of the stream.
        stream: u32,
        /// Where in its decompressed content.
        offset: usize,
        /// What was expected there.
        expected: &'static str,
    },
    /// An object is not where the cross-reference section says.
    MisplacedObject {
        /// The object number.
        object: u32,
    },
    /// Following references reaches the same object twice.
    ReferenceLoop {
        /// The object number.
        object: u32,
    },
    /// The file exceeds one of the fixed limits that protect from hostile files.
    Limit(&'static str),
    /// A required entry is missing.
    MissingEntry(&'static str),
    /// An entry has a value the standard does not allow.
    InvalidEntry(&'static str),
    /// The `/ByteRange` of a signature reaches past the end of the file.
    ByteRangePastEnd,
    /// A dictionary gives two values to a key that rades reads.
    RepeatedKey(String),
    /// The form already has a field with the name for the new one.
    FieldNameInUse(String),
    /// The name for the new field is empty or has a period, which only joins names.
    InvalidFieldName(String),
    /// The form has no signature field with the full name to sign.
    FieldNotFound(String),
    /// The field with the full name to sign is not a signature field.
    NotASignatureField(String),
    /// The field with the full name to sign already holds a signature.
    FieldAlreadySigned(String),
    /// The field to sign is not an object of its own, so a new revision cannot replace it.
    DirectField(String),
    /// An earlier signature locks the field to sign or to create.
    FieldLocked(String),
    /// The `/Lock` of this signed field has a `/P` of 1, so nothing may change after it, another
    /// signature included.
    LockedAgainstChanges(String),
    /// The field requires a seed value that the signature does not meet.
    SeedValueNotMet(String),
    /// The field requires a seed value that rades does not know how to check.
    SeedValueUnknown(String),
    /// The stamp has no place for the signature.
    NoStampPlace,
    /// The PDF has no page with this index, from 0.
    PageNotFound(usize),
    /// The box of the stamp on the page with this index has no area, or a side that is not finite.
    EmptyStampBox(usize),
    /// The signature field with this name has no box on a page, so a stamp has nowhere to go.
    FieldWithoutBox(String),
    /// The stamp has nothing to show: no text, or only spaces.
    EmptyStamp,
    /// The rubric of the stamp is a CMYK JPEG, whose colours may be inverted and no reader says.
    CmykRubric,
    /// The rubric of the stamp is a JPEG that a PDF cannot hold, for this reason.
    UnsupportedRubric(&'static str),
    /// The rubric of the stamp is not a valid JPEG, for this reason.
    DamagedRubric(&'static str),
    /// The font size of the stamp is not a positive number that a PDF can hold.
    InvalidFontSize,
    /// A page turns by a multiple of 90 degrees; this is not.
    InvalidRotation(u16),
    /// The stamp is more than once on the page with this index, that of the existing field included.
    RepeatedStampPage(usize),
    /// An earlier signature, by its certification or the `/Lock` of its field, allows no new
    /// annotations, which the copies of a stamp are.
    AnnotationsForbidden,
    /// A `/Reason` was asked for next to a signature policy or a commitment type, which EN 319 142-1
    /// Table 1 forbids.
    ReasonWithPolicyOrCommitment,
    /// The field to time-stamp holds no signature, or one not filled yet.
    FieldNotSigned(String),
    /// The field to time-stamp holds something other than a CMS signature.
    NotCmsSignature(String),
    /// Another signature or document time stamp covers the signature, which cannot change without
    /// breaking it.
    SignatureCovered {
        /// The full name of the field with the signature.
        field: String,
        /// The full name of the field that covers it.
        by: String,
    },
    /// The PDF is certified against any change, another signature included.
    CertifiedAgainstChanges,
    /// A certification has a `/P` outside 1 to 3, so what it allows is not known.
    UnknownCertificationLevel(i64),
    /// The PDF to certify already has a signature or a document time stamp.
    CertificationNotFirst,
    /// The PDF to time-stamp has no signature.
    NoSignature,
    /// What goes in the reserved space is longer than it.
    NotEnoughSpace {
        /// The bytes needed.
        needed: usize,
        /// The bytes reserved.
        reserved: usize,
    },
}

impl PdfError {
    fn fmt_encryption(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PasswordNeeded => f.write_str("pdf needs a password"),
            Self::WrongPassword => f.write_str("password does not open the pdf"),
            Self::UnsupportedEncryption(what) => {
                write!(f, "pdf encryption is not supported: {what}")
            }
            Self::DamagedEncryption { object } => {
                write!(f, "encrypted data of object {object} is damaged")
            }
            _ => f.write_str("pdf permissions do not allow the operation"),
        }
    }

    fn fmt_stamp(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoStampPlace => f.write_str("stamp has no place on any page"),
            Self::PageNotFound(page) => write!(f, "pdf has no page with index {page}"),
            Self::EmptyStampBox(page) => {
                write!(
                    f,
                    "box of the stamp on the page with index {page} has no area"
                )
            }
            Self::FieldWithoutBox(name) => {
                write!(
                    f,
                    "signature field {name:?} has no box on a page to draw the stamp in"
                )
            }
            Self::EmptyStamp => f.write_str("stamp has nothing to show"),
            Self::RepeatedStampPage(page) => {
                write!(f, "stamp is more than once on the page with index {page}")
            }
            Self::AnnotationsForbidden => f.write_str(
                "an earlier signature forbids new annotations, so the stamp cannot have copies",
            ),
            Self::UnsupportedRubric(why) => {
                write!(f, "rubric is a jpeg that a pdf cannot hold: it {why}")
            }
            Self::DamagedRubric(why) => write!(f, "rubric is not a valid jpeg: {why}"),
            Self::InvalidFontSize => f.write_str("font size of the stamp is not a positive number"),
            Self::InvalidRotation(degrees) => {
                write!(f, "rotation of {degrees} degrees is not a multiple of 90")
            }
            _ => f.write_str("rubric is a cmyk jpeg, which is not supported"),
        }
    }
}

impl fmt::Display for PdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHeader => f.write_str("file does not start with a pdf header"),
            Self::NoEndOfFile => f.write_str("file does not end in %%EOF"),
            Self::NoStartXref => f.write_str("no startxref before the last %%EOF"),
            Self::NoRevision => f.write_str("bytes after the last revision form none"),
            Self::NoXrefSection { offset } => {
                write!(f, "no cross-reference section at offset {offset}")
            }
            Self::UnsupportedFilter(filter) => {
                write!(f, "filter {filter} is not supported in this kind of stream")
            }
            Self::DamagedStream(what) => write!(f, "a stream is damaged: {what}"),
            Self::XrefLoop { offset } => write!(
                f,
                "cross-reference sections come back to the one at offset {offset}"
            ),
            Self::PasswordNeeded
            | Self::WrongPassword
            | Self::OperationNotPermitted
            | Self::UnsupportedEncryption(_)
            | Self::DamagedEncryption { .. } => self.fmt_encryption(f),
            Self::Syntax { offset, expected } => {
                write!(f, "expected {expected} at offset {offset}")
            }
            Self::StreamSyntax {
                stream,
                offset,
                expected,
            } => write!(
                f,
                "expected {expected} at offset {offset} of object stream {stream}"
            ),
            Self::MisplacedObject { object } => write!(
                f,
                "object {object} is not where the cross-reference section says"
            ),
            Self::ReferenceLoop { object } => {
                write!(f, "following references reaches object {object} twice")
            }
            Self::Limit(what) => write!(f, "pdf exceeds the limit on {what}"),
            Self::MissingEntry(entry) => write!(f, "pdf has no {entry}"),
            Self::InvalidEntry(entry) => write!(f, "pdf has an invalid {entry}"),
            Self::ByteRangePastEnd => f.write_str("/ByteRange reaches past the end of the file"),
            Self::RepeatedKey(key) => write!(f, "a dictionary has {key} twice"),
            Self::FieldNameInUse(name) => write!(f, "form already has a field named {name:?}"),
            Self::InvalidFieldName(name) => write!(f, "{name:?} cannot name a new field"),
            Self::FieldNotFound(name) => write!(f, "form has no field named {name:?}"),
            Self::NotASignatureField(name) => write!(f, "field {name:?} is not a signature field"),
            Self::FieldAlreadySigned(name) => write!(f, "field {name:?} is already signed"),
            Self::DirectField(name) => {
                write!(f, "field {name:?} is a direct object, which cannot be replaced")
            }
            Self::FieldLocked(name) => {
                write!(f, "field {name:?} is locked by an earlier signature")
            }
            Self::LockedAgainstChanges(name) => write!(
                f,
                "signed field {name:?} locks the pdf against any change, so it cannot be signed"
            ),
            Self::SeedValueNotMet(value) => write!(f, "required seed value {value} is not met"),
            Self::SeedValueUnknown(value) => write!(f, "required seed value {value} is not known"),
            Self::NoStampPlace
            | Self::PageNotFound(_)
            | Self::RepeatedStampPage(_)
            | Self::EmptyStampBox(_)
            | Self::FieldWithoutBox(_)
            | Self::EmptyStamp
            | Self::AnnotationsForbidden
            | Self::CmykRubric
            | Self::UnsupportedRubric(_)
            | Self::DamagedRubric(_)
            | Self::InvalidFontSize
            | Self::InvalidRotation(_) => self.fmt_stamp(f),
            Self::ReasonWithPolicyOrCommitment => f.write_str(
                "a reason cannot go with a signature policy or a commitment type in a pdf signature",
            ),
            Self::FieldNotSigned(name) => write!(f, "field {name:?} is not signed"),
            Self::NotCmsSignature(name) => {
                write!(f, "field {name:?} does not hold a cms signature")
            }
            Self::SignatureCovered { field, by } => write!(
                f,
                "signature of field {field:?} cannot change: that of field {by:?} covers it"
            ),
            Self::CertifiedAgainstChanges => {
                f.write_str("pdf is certified against any change, so it cannot be signed")
            }
            Self::UnknownCertificationLevel(level) => {
                write!(f, "certification level {level} is not 1, 2 or 3")
            }
            Self::CertificationNotFirst => f.write_str(
                "pdf already has a signature or a document time stamp, so it cannot be certified",
            ),
            Self::NoSignature => f.write_str("pdf has no signature to time-stamp"),
            Self::NotEnoughSpace { needed, reserved } => {
                write!(f, "{needed} bytes do not fit in the {reserved} reserved")
            }
        }
    }
}

impl std::error::Error for PdfError {}
