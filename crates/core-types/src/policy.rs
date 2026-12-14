use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum policy lease duration enforced across Cloud and Edge (30 minutes).
pub const MAX_POLICY_TTL_MS: i64 = 30 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MatchAction {
    SuppressLog,
    AlertL1,
    AlertL2,
    VlmVerify,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyTarget {
    pub camera_id: String,
    pub zone_id: String,
    pub target_classes: Vec<String>,
    #[serde(default)]
    pub required_sensor_id: Option<String>,
    #[serde(default = "default_sensor_window_ms")]
    pub sensor_window_ms: u64,
}

fn default_sensor_window_ms() -> u64 {
    1000
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAction {
    pub on_match: MatchAction,
    #[serde(default)]
    pub vlm_prompt: Option<String>,
    #[serde(default)]
    pub on_vlm_true: Option<MatchAction>,
    #[serde(default)]
    pub on_vlm_false: Option<MatchAction>,
    #[serde(default)]
    pub on_vlm_timeout: Option<MatchAction>,
}

/// Canonical Stage 1 policy matching `schemas/policy.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub schema_version: String,
    pub policy_id: String,
    pub node_id: String,
    pub seq: u64,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub issued_by_tg_id: i64,
    pub priority: u32,
    #[serde(default)]
    pub override_tamper: bool,
    pub target: PolicyTarget,
    pub action: PolicyAction,
    #[serde(default)]
    pub signature_ed25519: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyValidationError {
    #[error("unsupported schema_version: {0}")]
    UnsupportedSchema(String),
    #[error("tamper override is strictly forbidden")]
    TamperOverrideForbidden,
    #[error("invalid policy TTL ({ttl_ms} ms); must be in 1..={MAX_POLICY_TTL_MS}")]
    InvalidTtl { ttl_ms: i64 },
    #[error("issued_at_ms must be >= 0 (got {0})")]
    NegativeIssuedAt(i64),
    #[error("issued_by_tg_id must be >= 1 (got {0})")]
    InvalidIssuer(i64),
    #[error("policy seq must be >= 1")]
    InvalidSeq,
    #[error("policy priority ({0}) exceeds maximum 1000")]
    PriorityOutOfRange(u32),
    #[error("policy_id must be at least 4 non-whitespace characters")]
    InvalidPolicyId,
    #[error("node_id must not be empty")]
    EmptyNodeId,
    #[error("target camera_id and zone_id must not be empty")]
    EmptyTargetLocation,
    #[error("target_classes must not be empty or contain blank class names")]
    EmptyTargetClasses,
    #[error("sensor_window_ms ({0}) must be in 100..=10000")]
    InvalidSensorWindow(u64),
    #[error("VLM_VERIFY policy requires a non-empty vlm_prompt")]
    MissingVlmPrompt,
    #[error("VLM_VERIFY prompt exceeds 512 characters")]
    VlmPromptTooLong,
    #[error("VLM_VERIFY policy requires on_vlm_true, on_vlm_false, and on_vlm_timeout")]
    MissingVlmOutcomes,
    #[error("nested VLM_VERIFY actions are forbidden")]
    NestedVlmVerifyForbidden,
    #[error("fail-open on_vlm_timeout = SUPPRESS_LOG is forbidden")]
    FailOpenTimeoutForbidden,
}

impl Policy {
    /// Deterministic structural & safety check run before activating any policy in RAM.
    pub fn validate_safety(&self) -> Result<(), PolicyValidationError> {
        if self.schema_version != "1.0" {
            return Err(PolicyValidationError::UnsupportedSchema(
                self.schema_version.clone(),
            ));
        }
        if self.override_tamper {
            return Err(PolicyValidationError::TamperOverrideForbidden);
        }
        if self.issued_at_ms < 0 {
            return Err(PolicyValidationError::NegativeIssuedAt(self.issued_at_ms));
        }
        if self.issued_by_tg_id < 1 {
            return Err(PolicyValidationError::InvalidIssuer(self.issued_by_tg_id));
        }
        let ttl_ms = self
            .expires_at_ms
            .checked_sub(self.issued_at_ms)
            .ok_or(PolicyValidationError::InvalidTtl {
                ttl_ms: self.expires_at_ms.saturating_sub(self.issued_at_ms),
            })?;
        if ttl_ms <= 0 || ttl_ms > MAX_POLICY_TTL_MS {
            return Err(PolicyValidationError::InvalidTtl { ttl_ms });
        }
        if self.seq < 1 {
            return Err(PolicyValidationError::InvalidSeq);
        }
        if self.priority > 1000 {
            return Err(PolicyValidationError::PriorityOutOfRange(self.priority));
        }
        if self.policy_id.trim().len() < 4 {
            return Err(PolicyValidationError::InvalidPolicyId);
        }
        if self.node_id.trim().is_empty() {
            return Err(PolicyValidationError::EmptyNodeId);
        }
        if self.target.camera_id.trim().is_empty() || self.target.zone_id.trim().is_empty() {
            return Err(PolicyValidationError::EmptyTargetLocation);
        }
        if self.target.target_classes.is_empty()
            || self.target.target_classes.iter().any(|c| c.trim().is_empty())
        {
            return Err(PolicyValidationError::EmptyTargetClasses);
        }
        if !(100..=10_000).contains(&self.target.sensor_window_ms) {
            return Err(PolicyValidationError::InvalidSensorWindow(
                self.target.sensor_window_ms,
            ));
        }
        if self.action.on_match == MatchAction::VlmVerify {
            let raw_prompt = self
                .action
                .vlm_prompt
                .as_deref()
                .ok_or(PolicyValidationError::MissingVlmPrompt)?;
            if raw_prompt.trim().is_empty() {
                return Err(PolicyValidationError::MissingVlmPrompt);
            }
            if raw_prompt.chars().count() > 512 {
                return Err(PolicyValidationError::VlmPromptTooLong);
            }
            let outcomes = [
                self.action
                    .on_vlm_true
                    .ok_or(PolicyValidationError::MissingVlmOutcomes)?,
                self.action
                    .on_vlm_false
                    .ok_or(PolicyValidationError::MissingVlmOutcomes)?,
                self.action
                    .on_vlm_timeout
                    .ok_or(PolicyValidationError::MissingVlmOutcomes)?,
            ];
            for follow in outcomes {
                if follow == MatchAction::VlmVerify {
                    return Err(PolicyValidationError::NestedVlmVerifyForbidden);
                }
            }
            if outcomes[2] == MatchAction::SuppressLog {
                return Err(PolicyValidationError::FailOpenTimeoutForbidden);
            }
        }
        Ok(())
    }

    pub fn is_active_at(&self, now_ms: i64) -> bool {
        now_ms >= self.issued_at_ms && now_ms < self.expires_at_ms
    }
}
