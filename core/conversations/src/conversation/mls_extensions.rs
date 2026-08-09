use openmls::{
    extensions::ExtensionType,
    prelude::{
        Capabilities,
        tls_codec::{Deserialize, Error as TlsError, Serialize, Size, VLByteSlice, VLBytes},
    },
};
use std::io::{Read, Write};

use crate::types::ConvoMetadata;

/// MLS extension type carrying our [`ConvoMetadata`]. In the private-use
/// range (0xF000–0xFFFF) reserved by RFC 9420 for non-registered extensions.
pub const GROUP_METADATA_EXTENSION_TYPE: u16 = 0xFF01;

/// #graph-hiding Phase 1b: a random, per-conversation secret carried in the group
/// context. Being a GroupContext extension it is (a) identical for every member,
/// (b) STABLE across epochs (only a GroupContextExtensions proposal changes it —
/// we never send one), (c) delivered to late joiners inside the encrypted Welcome,
/// and (d) never present on the per-message wire. We derive the sealed-envelope
/// route_tag + outer_key from it, so graph-hiding no longer depends on epoch
/// agreement (the wall that killed the per-epoch exporter spikes). Private-use range.
pub const GROUP_SECRET_EXTENSION_TYPE: u16 = 0xFF02;

pub fn capabilities_with_group_metadata() -> Capabilities {
    capabilities_for(true)
}

/// Capabilities advertising our Unknown group-context extensions. The graph-secret
/// extension is always advertised; the metadata extension only for named groups.
pub fn capabilities_for(has_meta: bool) -> Capabilities {
    let mut ext_types = vec![ExtensionType::Unknown(GROUP_SECRET_EXTENSION_TYPE)];
    if has_meta {
        ext_types.push(ExtensionType::Unknown(GROUP_METADATA_EXTENSION_TYPE));
    }
    Capabilities::new(
        None, // default protocol versions
        None, // default ciphersuites
        Some(&ext_types),
        None, // default proposal types
        None, // default credential types
    )
}

/// Wire-format version of [`ConvoMetaInfo`], encoded as a `u16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
enum ConvoMetaInfoVersion {
    V1 = 1,
}

impl TryFrom<u16> for ConvoMetaInfoVersion {
    type Error = TlsError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::V1),
            other => Err(TlsError::DecodingError(format!(
                "unknown ConvoMetaInfo version {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConvoMetaInfo {
    version: ConvoMetaInfoVersion,
    name: String,
    desc: String,
    /// #349 security: the group creator's MLS **leaf-credential content**, written
    /// once at creation. Being a GroupContext extension it is authenticated (covered
    /// by the confirmation tag / transcript) and identical for every member, so a
    /// receiver can decide "was this Commit sent by the creator?" from group state
    /// rather than from a caller-local flag. Empty = not recorded (a group created
    /// before #349, or a GroupV2 metadata blob).
    creator: Vec<u8>,
}

impl ConvoMetaInfo {
    pub fn new(name: impl Into<String>, desc: impl Into<String>) -> Self {
        Self {
            version: ConvoMetaInfoVersion::V1,
            name: name.into(),
            desc: desc.into(),
            creator: Vec::new(),
        }
    }

    /// #349: as [`Self::new`], but recording the creator's leaf-credential content.
    pub fn new_with_creator(
        name: impl Into<String>,
        desc: impl Into<String>,
        creator: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            version: ConvoMetaInfoVersion::V1,
            name: name.into(),
            desc: desc.into(),
            creator: creator.into(),
        }
    }

    /// #349: the recorded creator's leaf-credential content; empty if none.
    pub fn creator(&self) -> &[u8] {
        &self.creator
    }

    pub fn to_extension_bytes(&self) -> Vec<u8> {
        // TLS presentation-language encoding — matches the MLS stack's wire
        // format. Writing to a Vec is infallible; the only error path is a
        // field exceeding tls_codec's ~1 GiB length cap, unreachable here.
        self.tls_serialize_detached()
            .expect("ConvoMetaInfo serialization to Vec is infallible")
    }

    pub fn from_extension_bytes(bytes: &[u8]) -> Result<Self, TlsError> {
        Self::tls_deserialize(&mut &bytes[..])
    }
}

// Each field is encoded as a variable-length opaque (`opaque <V>`); `IdentId`
// and `String` aren't `tls_codec` types, so we encode/decode their UTF-8 bytes.
//
// #349: `creator` is a TRAILING OPTIONAL field, written only when non-empty, and
// the version stays V1 on purpose. TLS presentation-language decoding is
// positional and `from_extension_bytes` does not require full consumption, so:
//   - a pre-#349 client reads version/name/desc out of a new blob and stops,
//     leaving the creator bytes unread (no flag day for group creation);
//   - a #349 client reading a pre-#349 blob hits EOF where the creator would be
//     and records "no creator" — which the receive-side gate treats as
//     "nobody may remove", i.e. fail-closed.
// Bumping the version instead would make old clients reject the whole extension,
// which is what classifies a welcome as a group vs a 1-1 (`read_metadata`).
impl Size for ConvoMetaInfo {
    fn tls_serialized_len(&self) -> usize {
        (self.version as u16).tls_serialized_len()
            + VLByteSlice(self.name.as_bytes()).tls_serialized_len()
            + VLByteSlice(self.desc.as_bytes()).tls_serialized_len()
            + if self.creator.is_empty() {
                0
            } else {
                VLByteSlice(&self.creator).tls_serialized_len()
            }
    }
}

impl Serialize for ConvoMetaInfo {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        let mut written = (self.version as u16).tls_serialize(writer)?;
        written += VLByteSlice(self.name.as_bytes()).tls_serialize(writer)?;
        written += VLByteSlice(self.desc.as_bytes()).tls_serialize(writer)?;
        if !self.creator.is_empty() {
            written += VLByteSlice(&self.creator).tls_serialize(writer)?;
        }
        Ok(written)
    }
}

impl Deserialize for ConvoMetaInfo {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        let version = ConvoMetaInfoVersion::try_from(u16::tls_deserialize(bytes)?)?;
        let name = vl_string(bytes)?;
        let desc = vl_string(bytes)?;
        // Absent (pre-#349 blob) → empty, never an error: see the note above.
        let creator = VLBytes::tls_deserialize(bytes)
            .map(Vec::<u8>::from)
            .unwrap_or_default();
        Ok(Self {
            version,
            name,
            desc,
            creator,
        })
    }
}

fn vl_string<R: Read>(bytes: &mut R) -> Result<String, TlsError> {
    let raw = VLBytes::tls_deserialize(bytes)?;
    String::from_utf8(raw.into())
        .map_err(|_| TlsError::DecodingError("invalid utf-8 in ConvoMetaInfo".into()))
}

impl From<ConvoMetaInfo> for ConvoMetadata {
    fn from(value: ConvoMetaInfo) -> Self {
        Self {
            name: value.name,
            desc: value.desc,
        }
    }
}

// #349 — wire compatibility of the trailing `creator` field. The receive-side removal
// gate reads the creator out of this blob, so a decoding regression here silently
// turns the gate into "no creator recorded" for every group. These pin both
// directions of the pre-#349 ↔ #349 boundary.
#[cfg(test)]
mod creator_codec_tests {
    use super::ConvoMetaInfo;

    const CREATOR: &[u8] = b"creator-leaf-credential";

    #[test]
    fn creator_survives_a_round_trip() {
        let bytes = ConvoMetaInfo::new_with_creator("group", "desc", CREATOR).to_extension_bytes();
        let back = ConvoMetaInfo::from_extension_bytes(&bytes).expect("decodes");
        assert_eq!(back.name, "group");
        assert_eq!(back.desc, "desc");
        assert_eq!(back.creator(), CREATOR);
    }

    // A pre-#349 blob (no creator) must still decode — and report no creator, which
    // is what makes the removal gate fail closed on legacy groups instead of panicking
    // or, worse, defaulting to "authorized".
    #[test]
    fn legacy_blob_without_creator_decodes_as_no_creator() {
        let legacy = ConvoMetaInfo::new("group", "desc").to_extension_bytes();
        let back = ConvoMetaInfo::from_extension_bytes(&legacy).expect("decodes");
        assert_eq!(back.name, "group");
        assert_eq!(back.desc, "desc");
        assert!(back.creator().is_empty(), "no creator recorded");
    }

    // Omitting the field entirely when empty keeps the encoding byte-identical to
    // pre-#349, so GroupV2 metadata and 1-1 blobs are untouched.
    #[test]
    fn empty_creator_is_not_written() {
        let with_empty =
            ConvoMetaInfo::new_with_creator("group", "desc", Vec::new()).to_extension_bytes();
        assert_eq!(
            with_empty,
            ConvoMetaInfo::new("group", "desc").to_extension_bytes()
        );
    }

    // A pre-#349 decoder reads version/name/desc positionally and stops; the creator
    // bytes are trailing, so a new blob must still yield the right name/desc when only
    // that prefix is consumed. Simulated by decoding the new blob truncated to the
    // legacy length.
    #[test]
    fn old_decoder_prefix_still_yields_name_and_desc() {
        let legacy_len = ConvoMetaInfo::new("group", "desc")
            .to_extension_bytes()
            .len();
        let new = ConvoMetaInfo::new_with_creator("group", "desc", CREATOR).to_extension_bytes();
        assert!(new.len() > legacy_len, "creator is appended, not inlined");
        assert_eq!(&new[..legacy_len], &ConvoMetaInfo::new("group", "desc").to_extension_bytes()[..]);
        let prefix = ConvoMetaInfo::from_extension_bytes(&new[..legacy_len]).expect("decodes");
        assert_eq!((prefix.name.as_str(), prefix.desc.as_str()), ("group", "desc"));
    }
}
