// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The constants and the element table are generated from the IANA registry
//! snapshot vendored in `data/iana/` (see `tools/gen-ipfix-elements.py`).
//! Identifiers are the IANA element ids. NetFlow v9 field types share them
//! only up to 127 (RFC 7012 sections 4 and 7.4); NetFlow v9 option scope
//! types and higher v9 field types are vendor-defined and may differ.

use std::ffi::CStr;

mod generated;

pub use generated::*;

/// Registry status of an Information Element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Status {
    /// The element is current.
    Current,
    /// The element is deprecated in favor of another element.
    Deprecated,
}

/// Metadata of one IANA-registered Information Element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InformationElement {
    id: u16,
    name: RegistryText,
    data_type: AbstractDataType,
    semantics: Option<DataTypeSemantics>,
    units: Option<RegistryText>,
    status: Status,
}

impl InformationElement {
    /// Element identifier.
    pub const fn id(&self) -> u16 {
        self.id
    }

    /// Registry name, for example `octetDeltaCount`.
    pub const fn name(&self) -> &'static str {
        self.name.text
    }

    /// Registry name as a NUL-terminated string.
    pub const fn name_cstr(&self) -> &'static CStr {
        self.name.c_text
    }

    /// Abstract data type of the element's value.
    pub const fn data_type(&self) -> AbstractDataType {
        self.data_type
    }

    /// Data type semantics, when the registry specifies one.
    pub const fn semantics(&self) -> Option<DataTypeSemantics> {
        self.semantics
    }

    /// Units of the value, for example `octets`, when the registry specifies them.
    pub const fn units(&self) -> Option<&'static str> {
        match self.units {
            Some(units) => Some(units.text),
            None => None,
        }
    }

    /// Units as a NUL-terminated string.
    pub const fn units_cstr(&self) -> Option<&'static CStr> {
        match self.units {
            Some(units) => Some(units.c_text),
            None => None,
        }
    }

    /// Registry status.
    pub const fn status(&self) -> Status {
        self.status
    }
}

/// A registry string usable from Rust and C, validated at compile time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RegistryText {
    text: &'static str,
    c_text: &'static CStr,
}

const fn text(bytes: &'static [u8]) -> RegistryText {
    let Ok(c_text) = CStr::from_bytes_with_nul(bytes) else {
        panic!("registry strings are NUL-terminated");
    };
    let Some((_, body)) = bytes.split_last() else {
        panic!("registry strings are NUL-terminated");
    };
    let Ok(text) = std::str::from_utf8(body) else {
        panic!("registry strings are UTF-8");
    };
    RegistryText { text, c_text }
}

/// Looks up the IANA metadata of element `id`, or `None` if it is unassigned
/// in the vendored registry snapshot.
pub fn lookup(id: u16) -> Option<&'static InformationElement> {
    ELEMENTS
        .binary_search_by_key(&id, |element| element.id)
        .ok()
        .map(|index| &ELEMENTS[index])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_and_unique() {
        assert!(ELEMENTS.windows(2).all(|pair| pair[0].id < pair[1].id));
    }

    #[test]
    fn lookup_returns_registry_metadata() {
        let element = lookup(OCTET_DELTA_COUNT).unwrap();
        assert_eq!(element.name(), "octetDeltaCount");
        assert_eq!(element.data_type(), AbstractDataType::Unsigned64);
        assert_eq!(element.data_type() as u8, 4);
        assert_eq!(element.semantics(), Some(DataTypeSemantics::DeltaCounter));
        assert_eq!(element.units(), Some("octets"));
        assert_eq!(element.status(), Status::Current);
        assert_eq!(lookup(SAMPLER_ID).unwrap().status(), Status::Deprecated);
        assert_eq!(lookup(SOURCE_IPV4_ADDRESS).unwrap().units(), None);
        assert!(lookup(0).is_none());
        assert!(lookup(u16::MAX).is_none());
    }
}
