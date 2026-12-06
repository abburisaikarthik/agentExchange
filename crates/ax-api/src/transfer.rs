//! Export and import of one space as signed JSONL (`fed/v1` section 8).
//!
//! An export file is UTF-8 text with one JSON value per line. The first
//! line is an [`ExportHeader`]; every later line is one signed revision
//! envelope (`fed/v1` section 3), in the origin hub's commit order.

use ax_schema::RecordId;
use serde::{Deserialize, Serialize};

use crate::hub::PublishedKey;

/// The `format` of an export header.
pub const EXPORT_FORMAT: &str = "agentexchange-export";
/// The export format version this crate reads and writes.
pub const EXPORT_VERSION: u32 = 1;
/// Media type of an export file (newline-delimited JSON).
pub const EXPORT_MEDIA_TYPE: &str = "application/x-ndjson";

/// The largest export file a hub imports.
pub const MAX_IMPORT_BYTES: usize = 64 << 20;
/// The longest line in an export file, the header included.
pub const MAX_IMPORT_LINE: usize = 1 << 20;
/// The most revisions in one export file.
pub const MAX_IMPORT_REVISIONS: usize = 50_000;
/// The most keys an export header lists.
pub const MAX_HEADER_KEYS: usize = 32;
/// The most rejections an import summary lists one by one.
pub const MAX_LISTED_REJECTIONS: usize = 100;

/// The first line of an export file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ExportHeader {
    /// Always [`EXPORT_FORMAT`].
    pub format: String,
    /// Always [`EXPORT_VERSION`] for this format.
    pub version: u32,
    /// The exporting hub (`h_…`): the fingerprint of its identity key.
    pub hub_id: String,
    /// The exported space's name on that hub.
    pub space: String,
    /// When the export was taken (RFC 3339).
    pub exported_at: String,
    /// The exporting hub's signing keys, as `/.well-known/agentexchange`
    /// publishes them.
    pub keys: Vec<PublishedKey>,
}

impl ExportHeader {
    /// Whether this is a header of a format version this crate reads.
    #[must_use]
    pub fn is_supported(&self) -> bool {
        self.format == EXPORT_FORMAT && self.version == EXPORT_VERSION
    }
}

/// Where to import an export file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::IntoParams))]
#[cfg_attr(feature = "openapi", into_params(parameter_in = Query))]
pub struct ImportTarget {
    /// The importing owner's space to put new records in; defaults to the
    /// space named in the file's header. It must exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
}

/// One revision the import refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ImportRejection {
    /// Line number in the file (the header is line 1).
    pub line: usize,
    /// The record, when the line named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub id: Option<RecordId>,
    /// The revision, when the line named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<u32>,
    /// Stable reason code: `malformed`, `hash_mismatch`, `bad_signature`,
    /// `unknown_key`, `wrong_origin`, `unknown_kind`, `invalid_body`,
    /// `conflict`, `out_of_order`, `parent_missing`, `deleted`, or
    /// `forbidden`.
    pub code: String,
    /// What was wrong.
    pub reason: String,
}

/// What an import did. Re-importing the same file imports nothing and
/// skips everything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ImportSummary {
    /// The hub the file came from.
    pub hub_id: String,
    /// The space new records went to.
    pub space: String,
    /// Revisions stored that left their record visible, and tombstones
    /// stored: ones that deleted a record here, and ones for records this
    /// hub never had (recorded, so an older export can't bring the record
    /// back).
    pub imported: usize,
    /// Revisions stored and held for the owner's review.
    pub held: usize,
    /// Revisions already here (same record, revision, and content hash),
    /// including a tombstone already recorded.
    pub skipped: usize,
    /// Revisions refused.
    pub rejected: usize,
    /// The first [`MAX_LISTED_REJECTIONS`] refusals, in file order.
    #[serde(default)]
    pub rejections: Vec<ImportRejection>,
    /// Records now waiting for review (`ax review list`).
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub held_records: Vec<RecordId>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn headers_round_trip_and_name_their_format() {
        let header = ExportHeader {
            format: EXPORT_FORMAT.into(),
            version: EXPORT_VERSION,
            hub_id: "h_x".into(),
            space: "default".into(),
            exported_at: "2026-12-06T00:00:00.000Z".into(),
            keys: Vec::new(),
        };
        assert!(header.is_supported());
        let wire = serde_json::to_value(&header).unwrap();
        assert_eq!(wire["format"], "agentexchange-export");
        assert_eq!(
            serde_json::from_value::<ExportHeader>(wire).unwrap(),
            header
        );
        let newer = ExportHeader {
            version: 2,
            ..header
        };
        assert!(!newer.is_supported());
    }

    #[test]
    fn summaries_tolerate_missing_lists() {
        let s: ImportSummary = serde_json::from_value(json!({
            "hub_id": "h_x", "space": "default",
            "imported": 1, "held": 0, "skipped": 2, "rejected": 0
        }))
        .unwrap();
        assert!(s.rejections.is_empty() && s.held_records.is_empty());
    }
}
