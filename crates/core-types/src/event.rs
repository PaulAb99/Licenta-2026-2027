use std::borrow::Cow;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

/// Graduated alert levels (`0..=3`) matching `schemas/event.schema.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum AlertLevel {
    L0Info = 0,
    L1Warning = 1,
    L2Critical = 2,
    L3Tamper = 3,
}

impl AlertLevel {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::L0Info),
            1 => Some(Self::L1Warning),
            2 => Some(Self::L2Critical),
            3 => Some(Self::L3Tamper),
            _ => None,
        }
    }
}

impl Serialize for AlertLevel {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for AlertLevel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AlertLevelVisitor;

        impl<'de> de::Visitor<'de> for AlertLevelVisitor {
            type Value = AlertLevel;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an integer alert level in 0..=3")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                u8::try_from(value)
                    .ok()
                    .and_then(AlertLevel::from_u8)
                    .ok_or_else(|| E::custom(format!("invalid alert_level {value}; expected 0..=3")))
            }
        }

        deserializer.deserialize_u8(AlertLevelVisitor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TriggerReason {
    SuppressedByPolicy,
    DefaultZoneWarning,
    ConfirmedZoneBreach,
    VlmVerificationRequested,
    PolicyVlmRejected,
    TamperImuImpact,
    TamperOpticalOcclusion,
    TamperSensorHeartbeatLost,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    pub class: Cow<'static, str>,
    pub confidence: f32,
    /// `[x_min, y_min, x_max, y_max]` normalized to `[0.0, 1.0]`.
    pub bbox_norm: [f32; 4],
}

impl Detection {
    pub fn new(
        class: impl Into<Cow<'static, str>>,
        confidence: f32,
        bbox_norm: [f32; 4],
    ) -> Self {
        Self {
            class: class.into(),
            confidence,
            bbox_norm,
        }
    }

    /// Bottom-center anchor point `(x_center, y_max)` used to check whether a person/object
    /// stands inside a floor/doorway polygon zone.
    pub fn foot_anchor(&self) -> (f32, f32) {
        let x_center = 0.5 * (self.bbox_norm[0] + self.bbox_norm[2]);
        let y_bottom = self.bbox_norm[3];
        (x_center, y_bottom)
    }

    /// Slightly inset bottom-center anchor `(x_center, y_max - 10% height)` used when a
    /// detection's feet are clipped against the bottom frame edge.
    pub fn bottom_inset_anchor(&self) -> (f32, f32) {
        let x_center = 0.5 * (self.bbox_norm[0] + self.bbox_norm[2]);
        let h = (self.bbox_norm[3] - self.bbox_norm[1]).max(0.0);
        let y_inset = (self.bbox_norm[3] - 0.10 * h).max(self.bbox_norm[1]);
        (x_center, y_inset)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorSnapshot {
    #[serde(default)]
    pub sensor_id: Option<String>,
    pub sensor_triggered: bool,
    #[serde(default)]
    pub tof_distance_mm: Option<u32>,
    pub imu_tamper: bool,
    #[serde(default)]
    pub light_lux: Option<f32>,
    pub heartbeat_ok: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventArtifacts {
    #[serde(default)]
    pub roi_sha256: Option<String>,
    #[serde(default)]
    pub clip_sha256: Option<String>,
}

/// Canonical Edge-to-Cloud security event matching `schemas/event.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdgeEvent {
    pub schema_version: String,
    pub event_id: String,
    pub node_id: String,
    pub seq: u64,
    pub timestamp_ms: i64,
    pub camera_id: String,
    #[serde(default)]
    pub zone_id: Option<String>,
    pub alert_level: AlertLevel,
    pub trigger_reason: TriggerReason,
    #[serde(default)]
    pub policy_id: Option<String>,
    pub detections: Vec<Detection>,
    pub sensor_snapshot: SensorSnapshot,
    pub artifacts: EventArtifacts,
    #[serde(default)]
    pub signature_ed25519: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_level_serializes_as_integer_and_rejects_out_of_range() {
        assert_eq!(serde_json::to_string(&AlertLevel::L0Info).unwrap(), "0");
        assert_eq!(serde_json::to_string(&AlertLevel::L3Tamper).unwrap(), "3");
        assert_eq!(
            serde_json::from_str::<AlertLevel>("2").unwrap(),
            AlertLevel::L2Critical
        );
        assert!(serde_json::from_str::<AlertLevel>("4").is_err());
        assert!(serde_json::from_str::<AlertLevel>("-1").is_err());
        assert!(serde_json::from_str::<AlertLevel>("\"2\"").is_err());
    }
}
