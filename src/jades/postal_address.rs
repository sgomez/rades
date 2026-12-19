//! The place of signing in `sigPl`: a schema.org `PostalAddress` (TS 119 182-1, section 5.2.4).

use crate::json::{Value, object, string};

/// A postal address with each of its fields optional.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostalAddress {
    street_address: Option<String>,
    post_office_box_number: Option<String>,
    postal_code: Option<String>,
    address_locality: Option<String>,
    address_region: Option<String>,
    address_country: Option<String>,
}

macro_rules! fields {
    ($($member:literal $field:ident $with:ident $doc:literal),* $(,)?) => {
        impl PostalAddress {
            $(
                #[doc = $doc]
                #[must_use]
                pub fn $with(mut self, value: impl Into<String>) -> Self {
                    self.$field = Some(value.into());
                    self
                }

                #[doc = concat!("The `", $member, "`.")]
                #[must_use]
                pub fn $field(&self) -> Option<&str> {
                    self.$field.as_deref()
                }
            )*

            pub(super) fn to_json(&self) -> String {
                object([$(self.$field.as_deref().map(|value| ($member, string(value)))),*]
                    .into_iter()
                    .flatten())
            }

            pub(super) fn from_json(value: &Value) -> Option<Self> {
                let members = value.as_object()?;
                let mut address = Self::default();
                for (name, member) in members {
                    let text = member.as_str()?.to_owned();
                    match name.as_str() {
                        $($member => address.$field = Some(text),)*
                        _ => return None,
                    }
                }
                Some(address)
            }
        }
    };
}

fields! {
    "streetAddress" street_address with_street_address "Sets `streetAddress`.",
    "postOfficeBoxNumber" post_office_box_number with_post_office_box_number "Sets `postOfficeBoxNumber`.",
    "postalCode" postal_code with_postal_code "Sets `postalCode`.",
    "addressLocality" address_locality with_address_locality "Sets `addressLocality`.",
    "addressRegion" address_region with_address_region "Sets `addressRegion`.",
    "addressCountry" address_country with_address_country "Sets `addressCountry`.",
}
