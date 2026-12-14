use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorKind {
    Heartbeat,
    ZoneTrigger,
    Tamper,
}

/// MQTT telemetry message published by ESP32 nodes and `tools/sim-esp32`,
/// matching `schemas/sensor_telemetry.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensorTelemetry {
    pub sensor_node_id: String,
    pub seq: u64,
    pub timestamp_ms: i64,
    pub kind: SensorKind,
    #[serde(default)]
    pub zone_sensor_id: Option<String>,
    pub zone_triggered: bool,
    #[serde(default)]
    pub tof_distance_mm: Option<u32>,
    pub imu_tamper: bool,
    #[serde(default)]
    pub imu_accel_delta_g: Option<f32>,
    #[serde(default)]
    pub light_lux: Option<f32>,
    #[serde(default)]
    pub light_tamper: bool,
    #[serde(default = "default_true")]
    pub clock_synced: bool,
}

fn default_true() -> bool {
    true
}
