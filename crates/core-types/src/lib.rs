//! Canonical domain contracts, spatial geometry, Ed25519 provenance + anti-replay,
//! and the deterministic Edge JSON Policy Engine shared across Edge and Cloud workers.

pub mod crypto;
pub mod engine;
pub mod event;
pub mod geometry;
pub mod policy;
pub mod sensor;

pub use crypto::{
    sha256_hex, sign_envelope, verify_envelope, CryptoError, EdgeKeypair, EdgeVerifier,
    MonotonicSeqGuard, SignedEnvelope,
};
pub use engine::{
    AdmissionError, AlertCooldownConfig, AlertCooldownGate, EvaluationDecision, EvaluationInput,
    GateDecision, PolicyEngine, VlmOutcome,
};
pub use event::{
    AlertLevel, Detection, EdgeEvent, EventArtifacts, SensorSnapshot, TriggerReason,
};
pub use geometry::{Point2D, PolygonZone, MAX_POLYGON_VERTICES};
pub use policy::{MatchAction, Policy, PolicyAction, PolicyTarget, PolicyValidationError};
pub use sensor::{SensorKind, SensorTelemetry};
