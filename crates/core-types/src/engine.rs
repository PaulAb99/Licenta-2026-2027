use std::collections::HashMap;

use thiserror::Error;

use crate::crypto::{
    verify_envelope, CryptoError, EdgeVerifier, MonotonicSeqGuard, SignedEnvelope,
};
use crate::event::{AlertLevel, Detection, TriggerReason};
use crate::geometry::PolygonZone;
use crate::policy::{MatchAction, Policy, PolicyValidationError};

const DEFAULT_SENSOR_WINDOW_MS: u64 = 1000;
const MAX_FUTURE_CLOCK_SKEW_MS: i64 = 250;
const MAX_POLICY_FUTURE_SKEW_MS: i64 = 30_000;

#[derive(Debug, Error)]
pub enum AdmissionError {
    #[error("signature or replay check failed: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid policy JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("policy safety validation failed: {0}")]
    Validation(#[from] PolicyValidationError),
    #[error("policy node_id mismatch (expected {expected}, got {got})")]
    NodeMismatch { expected: String, got: String },
    #[error("policy already expired (now_ms={now_ms}, expires_at_ms={expires_at_ms})")]
    Expired { now_ms: i64, expires_at_ms: i64 },
    #[error("policy issued too far in the future (now_ms={now_ms}, issued_at_ms={issued_at_ms})")]
    IssuedInFuture { now_ms: i64, issued_at_ms: i64 },
}

/// Per-frame + physical-sensor context fed into the deterministic in-memory PolicyEngine.
#[derive(Debug, Clone)]
pub struct EvaluationInput<'a> {
    pub now_ms: i64,
    pub camera_id: &'a str,
    pub zones: &'a [PolygonZone],
    pub detections: &'a [Detection],
    pub sensor_triggers: &'a HashMap<String, i64>,
    pub default_alert_classes: &'a [&'a str],
    pub imu_tamper: bool,
    pub optical_occlusion: bool,
    pub sensor_heartbeat_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationDecision {
    pub alert_level: AlertLevel,
    pub trigger_reason: TriggerReason,
    pub matched_policy_id: Option<String>,
    pub zone_id: Option<String>,
    pub triggering_detection_index: Option<usize>,
    pub vlm_prompt: Option<String>,
    /// Populated when `alert_level == L3Tamper` so simultaneous tamper channels are never masked.
    pub tamper_reasons: Vec<TriggerReason>,
}

/// Outcome of an asynchronous Stage 3 VLM ROI check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlmOutcome {
    VerifiedTrue,
    VerifiedFalse,
    TimedOut,
}

/// Deterministic `<0.2 ms` policy evaluator enforcing the v2 conflict hierarchy:
/// `1. Level 3 Tamper > 2. Explicit Escalation/Alert > 3. Active Lease (VLM/Suppress) > 4. Default Zone Policy`
#[derive(Debug, Default)]
pub struct PolicyEngine {
    policies: Vec<Policy>,
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self {
            policies: Vec::new(),
        }
    }

    pub fn upsert_policy(&mut self, policy: Policy) -> Result<(), PolicyValidationError> {
        policy.validate_safety()?;
        self.policies.retain(|p| p.policy_id != policy.policy_id);
        self.policies.push(policy);
        Ok(())
    }

    /// Verifies a signed wire envelope, validates policy safety, checks node binding, clock skew,
    /// and expiry, and advances `seq_guard` only after all checks succeed.
    pub fn admit_signed(
        &mut self,
        env: &SignedEnvelope,
        verifier: &EdgeVerifier,
        expected_node_id: &str,
        seq_guard: &mut MonotonicSeqGuard,
        now_ms: i64,
    ) -> Result<Policy, AdmissionError> {
        let raw = verify_envelope(env, verifier)?;
        let policy: Policy = serde_json::from_slice(&raw)?;
        self.admit_verified_policy(policy.clone(), expected_node_id, seq_guard, now_ms)?;
        Ok(policy)
    }

    fn admit_verified_policy(
        &mut self,
        policy: Policy,
        expected_node_id: &str,
        seq_guard: &mut MonotonicSeqGuard,
        now_ms: i64,
    ) -> Result<(), AdmissionError> {
        if policy.node_id != expected_node_id {
            return Err(AdmissionError::NodeMismatch {
                expected: expected_node_id.to_owned(),
                got: policy.node_id,
            });
        }
        policy.validate_safety()?;
        if policy.issued_at_ms > now_ms.saturating_add(MAX_POLICY_FUTURE_SKEW_MS) {
            return Err(AdmissionError::IssuedInFuture {
                now_ms,
                issued_at_ms: policy.issued_at_ms,
            });
        }
        if now_ms >= policy.expires_at_ms {
            return Err(AdmissionError::Expired {
                now_ms,
                expires_at_ms: policy.expires_at_ms,
            });
        }
        if policy.seq <= seq_guard.last_seq() {
            return Err(CryptoError::ReplaySequence {
                got: policy.seq,
                last: seq_guard.last_seq(),
            }
            .into());
        }
        seq_guard.accept(policy.seq)?;
        self.upsert_policy(policy)?;
        Ok(())
    }

    pub fn revoke_policy(&mut self, policy_id: &str) -> bool {
        let before = self.policies.len();
        self.policies.retain(|p| p.policy_id != policy_id);
        self.policies.len() != before
    }

    pub fn revoke_all(&mut self) -> usize {
        let count = self.policies.len();
        self.policies.clear();
        count
    }

    pub fn longest_remaining_ms(&self, now_ms: i64) -> Option<i64> {
        self.policies
            .iter()
            .filter_map(|p| {
                let rem = p.expires_at_ms.saturating_sub(now_ms);
                (rem > 0).then_some(rem)
            })
            .max()
    }

    pub fn purge_expired(&mut self, now_ms: i64) {
        self.policies.retain(|p| p.expires_at_ms > now_ms);
    }

    pub fn active_policies(&self, now_ms: i64) -> Vec<&Policy> {
        self.policies
            .iter()
            .filter(|p| p.is_active_at(now_ms))
            .collect()
    }

    /// Resolves a Stage 3 VLM check outcome against the matching policy's terminal branch.
    /// Fails closed to `(L1Warning, DefaultZoneWarning)` if the policy was revoked or expired
    /// while the async VLM request was in flight.
    pub fn resolve_vlm_outcome(
        &self,
        policy_id: &str,
        outcome: VlmOutcome,
    ) -> (AlertLevel, TriggerReason) {
        let action = self
            .policies
            .iter()
            .find(|p| p.policy_id == policy_id)
            .and_then(|p| match outcome {
                VlmOutcome::VerifiedTrue => p.action.on_vlm_true,
                VlmOutcome::VerifiedFalse => p.action.on_vlm_false,
                VlmOutcome::TimedOut => p.action.on_vlm_timeout,
            });
        match action {
            Some(MatchAction::SuppressLog) => {
                (AlertLevel::L0Info, TriggerReason::SuppressedByPolicy)
            }
            Some(MatchAction::AlertL1) => {
                (AlertLevel::L1Warning, TriggerReason::PolicyVlmRejected)
            }
            Some(MatchAction::AlertL2) => {
                (AlertLevel::L2Critical, TriggerReason::PolicyVlmRejected)
            }
            Some(MatchAction::VlmVerify) | None => {
                (AlertLevel::L1Warning, TriggerReason::DefaultZoneWarning)
            }
        }
    }

    /// Evaluates active policies independently across all zones on `input.camera_id` and all
    /// detections (preventing cross-class suppression bypass).
    pub fn evaluate(&self, input: &EvaluationInput<'_>) -> Option<EvaluationDecision> {
        // Tier 1: Non-overridable Level 3 Sabotage / Tamper checks (collect all active sources).
        if input.imu_tamper || input.optical_occlusion || !input.sensor_heartbeat_ok {
            let mut tamper_reasons = Vec::with_capacity(3);
            if input.imu_tamper {
                tamper_reasons.push(TriggerReason::TamperImuImpact);
            }
            if input.optical_occlusion {
                tamper_reasons.push(TriggerReason::TamperOpticalOcclusion);
            }
            if !input.sensor_heartbeat_ok {
                tamper_reasons.push(TriggerReason::TamperSensorHeartbeatLost);
            }
            return Some(EvaluationDecision {
                alert_level: AlertLevel::L3Tamper,
                trigger_reason: tamper_reasons[0],
                matched_policy_id: None,
                zone_id: None,
                triggering_detection_index: None,
                vlm_prompt: None,
                tamper_reasons,
            });
        }

        let mut best: Option<(AlertLevel, TriggerReason, Option<&Policy>, &str, usize)> = None;

        for zone in input.zones {
            if zone.camera_id != input.camera_id {
                continue;
            }
            let paired_sensor_confirmed = zone
                .paired_sensor_id
                .as_deref()
                .map(|sid| {
                    Self::trigger_within_window(
                        input.sensor_triggers,
                        sid,
                        input.now_ms,
                        DEFAULT_SENSOR_WINDOW_MS,
                    )
                })
                .unwrap_or(false);

            for (det_idx, det) in input.detections.iter().enumerate() {
                if !zone.contains_detection_foot(det) {
                    continue;
                }

                let matched_policy = self
                    .policies
                    .iter()
                    .filter(|p| {
                        p.is_active_at(input.now_ms)
                            && p.target.camera_id == input.camera_id
                            && p.target.zone_id == zone.zone_id
                            && p.target
                                .target_classes
                                .iter()
                                .any(|cls| cls.eq_ignore_ascii_case(&det.class))
                            && Self::sensor_requirement_met(p, input)
                    })
                    .max_by(|a, b| Self::policy_order(a).cmp(&Self::policy_order(b)));

                let candidate = if let Some(policy) = matched_policy {
                    let (level, reason) = match policy.action.on_match {
                        MatchAction::AlertL2 => {
                            (AlertLevel::L2Critical, TriggerReason::ConfirmedZoneBreach)
                        }
                        MatchAction::AlertL1 => {
                            (AlertLevel::L1Warning, TriggerReason::DefaultZoneWarning)
                        }
                        MatchAction::VlmVerify => (
                            AlertLevel::L1Warning,
                            TriggerReason::VlmVerificationRequested,
                        ),
                        MatchAction::SuppressLog => {
                            (AlertLevel::L0Info, TriggerReason::SuppressedByPolicy)
                        }
                    };
                    (level, reason, Some(policy), zone.zone_id.as_str(), det_idx)
                } else {
                    let is_default_alert_class = input
                        .default_alert_classes
                        .iter()
                        .any(|cls| cls.eq_ignore_ascii_case(&det.class));
                    if !is_default_alert_class {
                        continue;
                    }
                    if paired_sensor_confirmed {
                        (
                            AlertLevel::L2Critical,
                            TriggerReason::ConfirmedZoneBreach,
                            None,
                            zone.zone_id.as_str(),
                            det_idx,
                        )
                    } else {
                        (
                            AlertLevel::L1Warning,
                            TriggerReason::DefaultZoneWarning,
                            None,
                            zone.zone_id.as_str(),
                            det_idx,
                        )
                    }
                };

                let replace = match best {
                    None => true,
                    Some(current) => Self::decision_rank(candidate) > Self::decision_rank(current),
                };
                if replace {
                    best = Some(candidate);
                }
            }
        }

        best.map(
            |(alert_level, trigger_reason, policy, zone_id, det_idx)| EvaluationDecision {
                alert_level,
                trigger_reason,
                matched_policy_id: policy.map(|p| p.policy_id.clone()),
                zone_id: Some(zone_id.to_owned()),
                triggering_detection_index: Some(det_idx),
                vlm_prompt: policy.and_then(|p| {
                    (p.action.on_match == MatchAction::VlmVerify)
                        .then(|| p.action.vlm_prompt.clone())
                        .flatten()
                }),
                tamper_reasons: Vec::new(),
            },
        )
    }

    fn policy_order(p: &Policy) -> (u8, u32, u64) {
        (Self::action_rank(p.action.on_match), p.priority, p.seq)
    }

    fn decision_rank(
        decision: (AlertLevel, TriggerReason, Option<&Policy>, &str, usize),
    ) -> (AlertLevel, Option<(u8, u32, u64)>) {
        (decision.0, decision.2.map(Self::policy_order))
    }

    fn sensor_requirement_met(policy: &Policy, input: &EvaluationInput<'_>) -> bool {
        match policy.target.required_sensor_id.as_deref() {
            None => true,
            Some(req_id) => Self::trigger_within_window(
                input.sensor_triggers,
                req_id,
                input.now_ms,
                policy.target.sensor_window_ms,
            ),
        }
    }

    fn trigger_within_window(
        sensor_triggers: &HashMap<String, i64>,
        sensor_id: &str,
        now_ms: i64,
        window_ms: u64,
    ) -> bool {
        let Some(&t) = sensor_triggers.get(sensor_id) else {
            return false;
        };
        let Some(delta) = now_ms.checked_sub(t) else {
            return false;
        };
        let max_window = i64::try_from(window_ms).unwrap_or(i64::MAX);
        (-MAX_FUTURE_CLOCK_SKEW_MS..=max_window).contains(&delta)
    }

    fn action_rank(action: MatchAction) -> u8 {
        match action {
            MatchAction::AlertL2 => 4,
            MatchAction::AlertL1 => 3,
            MatchAction::VlmVerify => 2,
            MatchAction::SuppressLog => 1,
        }
    }
}

/// Per-level cooldown configuration preventing alert/VLM/MP4 storms at 15–30 FPS.
#[derive(Debug, Clone, Copy)]
pub struct AlertCooldownConfig {
    pub l1_ms: i64,
    pub l2_ms: i64,
    pub l3_ms: i64,
    pub vlm_ms: i64,
}

impl Default for AlertCooldownConfig {
    fn default() -> Self {
        Self {
            l1_ms: 5_000,
            l2_ms: 15_000,
            l3_ms: 10_000,
            vlm_ms: 3_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateDecision {
    pub should_emit: bool,
    pub escalated: bool,
}

#[derive(Debug, Clone, Copy)]
struct LastEmitted {
    level: AlertLevel,
    reason: TriggerReason,
    emitted_at_ms: i64,
}

/// Stateful per-zone alert deduplicator and escalation gate.
#[derive(Debug)]
pub struct AlertCooldownGate {
    cfg: AlertCooldownConfig,
    last_by_zone: HashMap<String, LastEmitted>,
    suppressed_count: u64,
}

impl Default for AlertCooldownGate {
    fn default() -> Self {
        Self::new(AlertCooldownConfig::default())
    }
}

impl AlertCooldownGate {
    pub fn new(cfg: AlertCooldownConfig) -> Self {
        Self {
            cfg,
            last_by_zone: HashMap::new(),
            suppressed_count: 0,
        }
    }

    pub fn suppressed_count(&self) -> u64 {
        self.suppressed_count
    }

    fn cooldown_for(&self, decision: &EvaluationDecision) -> i64 {
        if decision.trigger_reason == TriggerReason::VlmVerificationRequested {
            return self.cfg.vlm_ms;
        }
        match decision.alert_level {
            AlertLevel::L0Info => 0,
            AlertLevel::L1Warning => self.cfg.l1_ms,
            AlertLevel::L2Critical => self.cfg.l2_ms,
            AlertLevel::L3Tamper => self.cfg.l3_ms,
        }
    }

    /// Returns whether an external alert/ROI/clip upload should fire for `decision`.
    pub fn evaluate(&mut self, now_ms: i64, decision: &EvaluationDecision) -> GateDecision {
        if decision.alert_level == AlertLevel::L0Info {
            return GateDecision {
                should_emit: false,
                escalated: false,
            };
        }

        let key = decision.zone_id.as_deref().unwrap_or("__global__");
        let cooldown = self.cooldown_for(decision);

        if let Some(prev) = self.last_by_zone.get(key).copied() {
            let escalated = decision.alert_level > prev.level;
            let new_tamper_reason = decision.alert_level == AlertLevel::L3Tamper
                && decision.trigger_reason != prev.reason;
            let elapsed = now_ms.saturating_sub(prev.emitted_at_ms) >= cooldown;

            if escalated || new_tamper_reason || elapsed {
                self.last_by_zone.insert(
                    key.to_owned(),
                    LastEmitted {
                        level: decision.alert_level,
                        reason: decision.trigger_reason,
                        emitted_at_ms: now_ms,
                    },
                );
                GateDecision {
                    should_emit: true,
                    escalated,
                }
            } else {
                self.suppressed_count = self.suppressed_count.saturating_add(1);
                GateDecision {
                    should_emit: false,
                    escalated: false,
                }
            }
        } else {
            self.last_by_zone.insert(
                key.to_owned(),
                LastEmitted {
                    level: decision.alert_level,
                    reason: decision.trigger_reason,
                    emitted_at_ms: now_ms,
                },
            );
            GateDecision {
                should_emit: true,
                escalated: false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{sign_envelope, EdgeKeypair, MonotonicSeqGuard};
    use crate::event::EdgeEvent;
    use crate::geometry::Point2D;
    use crate::policy::{PolicyAction, PolicyTarget};
    use crate::sensor::SensorTelemetry;

    fn sample_zone() -> PolygonZone {
        PolygonZone {
            zone_id: "left_door".into(),
            camera_id: "cam_door_01".into(),
            vertices: vec![
                Point2D { x: 0.2, y: 0.2 },
                Point2D { x: 0.8, y: 0.2 },
                Point2D { x: 0.8, y: 0.95 },
                Point2D { x: 0.2, y: 0.95 },
            ],
            paired_sensor_id: Some("tof_door_01".into()),
        }
    }

    fn det_in_zone(class: &'static str) -> Detection {
        Detection::new(class, 0.91, [0.40, 0.25, 0.60, 0.90])
    }

    fn base_policy() -> Policy {
        serde_json::from_str(include_str!("../../../tests/fixtures/valid_policy.json")).unwrap()
    }

    #[test]
    fn loads_shared_json_fixtures_and_enforces_guardrails() {
        let valid_pol_raw = include_str!("../../../tests/fixtures/valid_policy.json");
        let valid_pol: Policy = serde_json::from_str(valid_pol_raw).expect("valid_policy.json");
        assert!(valid_pol.validate_safety().is_ok());

        let bad_pol_raw =
            include_str!("../../../tests/fixtures/invalid_tamper_override_policy.json");
        let bad_pol: Policy = serde_json::from_str(bad_pol_raw).expect("bad policy parses");
        assert_eq!(
            bad_pol.validate_safety(),
            Err(PolicyValidationError::TamperOverrideForbidden)
        );

        let evt_raw = include_str!("../../../tests/fixtures/valid_event.json");
        let evt: EdgeEvent = serde_json::from_str(evt_raw).expect("valid_event.json");
        assert_eq!(evt.alert_level, AlertLevel::L2Critical);

        let jsonl = include_str!("../../../tests/fixtures/sample_replay_sensors.jsonl");
        let parsed: Vec<SensorTelemetry> = jsonl
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("sensor jsonl line"))
            .collect();
        assert_eq!(parsed.len(), 3);
        assert!(parsed.iter().all(|s| s.clock_synced));
    }

    #[test]
    fn tamper_always_overrides_active_suppression_policy_and_collects_all_reasons() {
        let mut engine = PolicyEngine::new();
        let mut suppress = base_policy();
        suppress.action.on_match = MatchAction::SuppressLog;
        engine.upsert_policy(suppress).unwrap();

        let zones = [sample_zone()];
        let dets = vec![det_in_zone("person")];
        let triggers = HashMap::from([("tof_door_01".to_string(), 1797062449800)]);

        // Normal condition under active suppression lease -> L0Info.
        let normal = engine
            .evaluate(&EvaluationInput {
                now_ms: 1797062450000,
                camera_id: "cam_door_01",
                zones: &zones,
                detections: &dets,
                sensor_triggers: &triggers,
                default_alert_classes: &["person"],
                imu_tamper: false,
                optical_occlusion: false,
                sensor_heartbeat_ok: true,
            })
            .unwrap();
        assert_eq!(normal.alert_level, AlertLevel::L0Info);
        assert_eq!(normal.triggering_detection_index, Some(0));
        assert_eq!(normal.zone_id.as_deref(), Some("left_door"));

        // Simultaneous IMU + optical occlusion + heartbeat loss -> all reasons recorded.
        let tampered = engine
            .evaluate(&EvaluationInput {
                now_ms: 1797062450000,
                camera_id: "cam_door_01",
                zones: &zones,
                detections: &dets,
                sensor_triggers: &triggers,
                default_alert_classes: &["person"],
                imu_tamper: true,
                optical_occlusion: true,
                sensor_heartbeat_ok: false,
            })
            .unwrap();
        assert_eq!(tampered.alert_level, AlertLevel::L3Tamper);
        assert_eq!(tampered.trigger_reason, TriggerReason::TamperImuImpact);
        assert_eq!(
            tampered.tamper_reasons,
            vec![
                TriggerReason::TamperImuImpact,
                TriggerReason::TamperOpticalOcclusion,
                TriggerReason::TamperSensorHeartbeatLost,
            ]
        );
    }

    #[test]
    fn cross_class_suppression_does_not_suppress_person_alert_and_records_exact_index() {
        let mut engine = PolicyEngine::new();
        let mut dog_suppress = base_policy();
        dog_suppress.policy_id = "pol_suppress_dog".into();
        dog_suppress.target.target_classes = vec!["dog".into()];
        dog_suppress.target.required_sensor_id = None;
        dog_suppress.action.on_match = MatchAction::SuppressLog;
        engine.upsert_policy(dog_suppress).unwrap();

        let zones = [sample_zone()];
        let dets = vec![det_in_zone("dog"), det_in_zone("person")];
        let triggers = HashMap::new();

        let decision = engine
            .evaluate(&EvaluationInput {
                now_ms: 1797062450000,
                camera_id: "cam_door_01",
                zones: &zones,
                detections: &dets,
                sensor_triggers: &triggers,
                default_alert_classes: &["person"],
                imu_tamper: false,
                optical_occlusion: false,
                sensor_heartbeat_ok: true,
            })
            .unwrap();

        assert_eq!(decision.alert_level, AlertLevel::L1Warning);
        assert_eq!(decision.trigger_reason, TriggerReason::DefaultZoneWarning);
        assert_eq!(decision.matched_policy_id, None);
        assert_eq!(decision.triggering_detection_index, Some(1));
    }

    #[test]
    fn multi_zone_evaluates_all_zones_for_camera() {
        let engine = PolicyEngine::new();
        let z1 = sample_zone();
        let z2 = PolygonZone {
            zone_id: "lab_bench".into(),
            camera_id: "cam_door_01".into(),
            vertices: vec![
                Point2D { x: 0.0, y: 0.0 },
                Point2D { x: 0.19, y: 0.0 },
                Point2D { x: 0.19, y: 0.5 },
                Point2D { x: 0.0, y: 0.5 },
            ],
            paired_sensor_id: Some("tof_bench_01".into()),
        };
        let zones = [z1, z2];
        let dets = vec![Detection::new("person", 0.9, [0.05, 0.1, 0.15, 0.4])];
        let triggers = HashMap::from([("tof_bench_01".to_string(), 1797062449900)]);

        let dec = engine
            .evaluate(&EvaluationInput {
                now_ms: 1797062450000,
                camera_id: "cam_door_01",
                zones: &zones,
                detections: &dets,
                sensor_triggers: &triggers,
                default_alert_classes: &["person"],
                imu_tamper: false,
                optical_occlusion: false,
                sensor_heartbeat_ok: true,
            })
            .unwrap();
        assert_eq!(dec.zone_id.as_deref(), Some("lab_bench"));
        assert_eq!(dec.alert_level, AlertLevel::L2Critical);
    }

    #[test]
    fn tier4_ignores_non_default_alert_classes() {
        let engine = PolicyEngine::new();
        let zones = [sample_zone()];
        let dets = vec![det_in_zone("chair"), det_in_zone("cup")];
        let triggers = HashMap::from([("tof_door_01".to_string(), 1797062449800)]);

        let decision = engine.evaluate(&EvaluationInput {
            now_ms: 1797062450000,
            camera_id: "cam_door_01",
            zones: &zones,
            detections: &dets,
            sensor_triggers: &triggers,
            default_alert_classes: &["person"],
            imu_tamper: false,
            optical_occlusion: false,
            sensor_heartbeat_ok: true,
        });

        assert_eq!(decision, None);
    }

    #[test]
    fn required_sensor_id_mismatch_and_timestamp_bounds_enforced() {
        let mut engine = PolicyEngine::new();
        let mut pol = base_policy();
        pol.action.on_match = MatchAction::AlertL2;
        pol.target.required_sensor_id = Some("tof_door_01".into());
        pol.target.sensor_window_ms = 1000;
        engine.upsert_policy(pol).unwrap();

        let zones = [sample_zone()];
        let dets = vec![det_in_zone("person")];

        let wrong_sensor = HashMap::from([("pir_hall_02".to_string(), 1797062449900)]);
        let d_wrong = engine
            .evaluate(&EvaluationInput {
                now_ms: 1797062450000,
                camera_id: "cam_door_01",
                zones: &zones,
                detections: &dets,
                sensor_triggers: &wrong_sensor,
                default_alert_classes: &["person"],
                imu_tamper: false,
                optical_occlusion: false,
                sensor_heartbeat_ok: true,
            })
            .unwrap();
        assert_eq!(d_wrong.alert_level, AlertLevel::L1Warning);
        assert_eq!(d_wrong.matched_policy_id, None);

        let future_sensor = HashMap::from([("tof_door_01".to_string(), 1797062450500)]);
        let d_future = engine
            .evaluate(&EvaluationInput {
                now_ms: 1797062450000,
                camera_id: "cam_door_01",
                zones: &zones,
                detections: &dets,
                sensor_triggers: &future_sensor,
                default_alert_classes: &["person"],
                imu_tamper: false,
                optical_occlusion: false,
                sensor_heartbeat_ok: true,
            })
            .unwrap();
        assert_eq!(d_future.alert_level, AlertLevel::L1Warning);

        let overflow_sensor = HashMap::from([("tof_door_01".to_string(), i64::MIN)]);
        let d_overflow = engine
            .evaluate(&EvaluationInput {
                now_ms: 1797062450000,
                camera_id: "cam_door_01",
                zones: &zones,
                detections: &dets,
                sensor_triggers: &overflow_sensor,
                default_alert_classes: &["person"],
                imu_tamper: false,
                optical_occlusion: false,
                sensor_heartbeat_ok: true,
            })
            .unwrap();
        assert_eq!(d_overflow.alert_level, AlertLevel::L1Warning);
    }

    #[test]
    fn policy_validation_enforces_issuer_vlm_outcomes_and_ttl() {
        let mut bad_issuer = base_policy();
        bad_issuer.issued_by_tg_id = 0;
        assert_eq!(
            bad_issuer.validate_safety(),
            Err(PolicyValidationError::InvalidIssuer(0))
        );

        let mut missing_outcome = base_policy();
        missing_outcome.action.on_vlm_timeout = None;
        assert_eq!(
            missing_outcome.validate_safety(),
            Err(PolicyValidationError::MissingVlmOutcomes)
        );

        let mut wrap = base_policy();
        wrap.issued_at_ms = i64::MAX;
        wrap.expires_at_ms = i64::MIN;
        assert!(matches!(
            wrap.validate_safety(),
            Err(PolicyValidationError::InvalidTtl { .. })
        ));

        let mut max_ttl = base_policy();
        max_ttl.issued_at_ms = 0;
        max_ttl.expires_at_ms = i64::MAX;
        assert!(matches!(
            max_ttl.validate_safety(),
            Err(PolicyValidationError::InvalidTtl { .. })
        ));

        let mut fail_open = base_policy();
        fail_open.action = PolicyAction {
            on_match: MatchAction::VlmVerify,
            vlm_prompt: Some("Is this a courier?".into()),
            on_vlm_true: Some(MatchAction::SuppressLog),
            on_vlm_false: Some(MatchAction::AlertL2),
            on_vlm_timeout: Some(MatchAction::SuppressLog),
        };
        assert_eq!(
            fail_open.validate_safety(),
            Err(PolicyValidationError::FailOpenTimeoutForbidden)
        );

        let mut nested_vlm = base_policy();
        nested_vlm.action.on_vlm_true = Some(MatchAction::VlmVerify);
        assert_eq!(
            nested_vlm.validate_safety(),
            Err(PolicyValidationError::NestedVlmVerifyForbidden)
        );

        let mut bad_window = Policy {
            target: PolicyTarget {
                sensor_window_ms: 50,
                ..base_policy().target
            },
            ..base_policy()
        };
        bad_window.priority = 500;
        assert_eq!(
            bad_window.validate_safety(),
            Err(PolicyValidationError::InvalidSensorWindow(50))
        );
    }

    #[test]
    fn signed_envelope_admission_checks_clock_skew_and_vlm_resolution() {
        let kp = EdgeKeypair::from_secret_bytes(&[7u8; 32]);
        let verifier = kp.verifier();
        let mut engine = PolicyEngine::new();
        let mut seq_guard = MonotonicSeqGuard::default();

        // Future issued_at_ms > 30s -> rejected without burning seq.
        let mut future_pol = base_policy();
        future_pol.seq = 5;
        future_pol.issued_at_ms = 1797062500000;
        future_pol.expires_at_ms = 1797062580000;
        let future_env = sign_envelope(&kp, &serde_json::to_vec(&future_pol).unwrap());
        let err = engine
            .admit_signed(&future_env, &verifier, "rpi5-lab-01", &mut seq_guard, 1797062450000)
            .unwrap_err();
        assert!(matches!(err, AdmissionError::IssuedInFuture { .. }));
        assert_eq!(seq_guard.last_seq(), 0);

        // Wrong node_id -> rejected WITHOUT burning seq=5.
        let mut wrong_node = base_policy();
        wrong_node.seq = 5;
        wrong_node.node_id = "other-node".into();
        let wrong_env = sign_envelope(&kp, &serde_json::to_vec(&wrong_node).unwrap());
        let err = engine
            .admit_signed(&wrong_env, &verifier, "rpi5-lab-01", &mut seq_guard, 1797062450000)
            .unwrap_err();
        assert!(matches!(err, AdmissionError::NodeMismatch { .. }));
        assert_eq!(seq_guard.last_seq(), 0);

        // Valid policy with same seq=5 -> admitted!
        let mut valid = base_policy();
        valid.seq = 5;
        let valid_env = sign_envelope(&kp, &serde_json::to_vec(&valid).unwrap());
        let admitted = engine
            .admit_signed(&valid_env, &verifier, "rpi5-lab-01", &mut seq_guard, 1797062450000)
            .unwrap();
        assert_eq!(admitted.policy_id, valid.policy_id);
        assert_eq!(seq_guard.last_seq(), 5);

        // Stage 3 VLM resolution maps outcomes and fails closed for unknown policy IDs.
        assert_eq!(
            engine.resolve_vlm_outcome(&valid.policy_id, VlmOutcome::VerifiedTrue),
            (AlertLevel::L0Info, TriggerReason::SuppressedByPolicy)
        );
        assert_eq!(
            engine.resolve_vlm_outcome(&valid.policy_id, VlmOutcome::VerifiedFalse),
            (AlertLevel::L2Critical, TriggerReason::PolicyVlmRejected)
        );
        assert_eq!(
            engine.resolve_vlm_outcome(&valid.policy_id, VlmOutcome::TimedOut),
            (AlertLevel::L1Warning, TriggerReason::PolicyVlmRejected)
        );
        assert_eq!(
            engine.resolve_vlm_outcome("missing", VlmOutcome::TimedOut),
            (AlertLevel::L1Warning, TriggerReason::DefaultZoneWarning)
        );

        // Replay of seq=5 -> rejected.
        let err = engine
            .admit_signed(&valid_env, &verifier, "rpi5-lab-01", &mut seq_guard, 1797062450000)
            .unwrap_err();
        assert!(matches!(err, AdmissionError::Crypto(CryptoError::ReplaySequence { .. })));

        assert_eq!(engine.longest_remaining_ms(1797062450000), Some(130_000));
        assert_eq!(engine.revoke_all(), 1);
    }

    #[test]
    fn cooldown_gate_deduplicates_same_level_and_escalates_immediately() {
        let mut gate = AlertCooldownGate::new(AlertCooldownConfig {
            l1_ms: 5_000,
            l2_ms: 10_000,
            l3_ms: 8_000,
            vlm_ms: 3_000,
        });
        let l1 = EvaluationDecision {
            alert_level: AlertLevel::L1Warning,
            trigger_reason: TriggerReason::DefaultZoneWarning,
            matched_policy_id: None,
            zone_id: Some("left_door".into()),
            triggering_detection_index: Some(0),
            vlm_prompt: None,
            tamper_reasons: Vec::new(),
        };
        assert_eq!(
            gate.evaluate(1_000, &l1),
            GateDecision { should_emit: true, escalated: false }
        );
        assert_eq!(
            gate.evaluate(2_000, &l1),
            GateDecision { should_emit: false, escalated: false }
        );
        assert_eq!(gate.suppressed_count(), 1);

        let l2 = EvaluationDecision {
            alert_level: AlertLevel::L2Critical,
            trigger_reason: TriggerReason::ConfirmedZoneBreach,
            ..l1.clone()
        };
        assert_eq!(
            gate.evaluate(2_500, &l2),
            GateDecision { should_emit: true, escalated: true }
        );
        assert_eq!(
            gate.evaluate(12_600, &l2),
            GateDecision { should_emit: true, escalated: false }
        );
    }
}
