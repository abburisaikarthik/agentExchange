//! Record types for agentExchange: identifiers, the signed revision envelope
//! (`fed/v1` section 3), the kind registry, and JSON Schema validation of
//! kind bodies against `schemas/kinds/`.

mod envelope;
mod ids;
pub mod kinds;
mod registry;
mod select;

pub use envelope::{
    Envelope, EnvelopeError, License, SIGNATURE_ALG, SignatureBlock, Source, Timestamp,
    UnsignedEnvelope,
};
pub use ids::{AgentRef, IdError, KindName, RecordId};
pub use registry::{
    KindConfig, KindRegistry, KindSpec, ParentRule, RegistryError, ValidationIssue,
};
pub use select::{all_strings, select_strings};
