package contracts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
)

const (
	SchemaVersionV2 = "2.0"
	MaxPolicyTTLms  = 30 * 60 * 1000 // 1800s (30 minutes)
	MaxPolygonVerts = 64
	MaxZoneDwellMs  = 60_000

	DomainEvent        = "licenta.v2.event"
	DomainConfigBundle = "licenta.v2.config_bundle"
	DomainPolicy       = "licenta.v2.policy"

	ActionSuppressLog = "SUPPRESS_LOG"
	ActionAlertL1     = "ALERT_L1"
	ActionAlertL2     = "ALERT_L2"
	ActionVlmVerify   = "VLM_VERIFY"

	TriggerSuppressedByPolicy       = "SUPPRESSED_BY_POLICY"
	TriggerDefaultZoneWarning       = "DEFAULT_ZONE_WARNING"
	TriggerConfirmedZoneBreach      = "CONFIRMED_ZONE_BREACH"
	TriggerVlmVerificationRequested = "VLM_VERIFICATION_REQUESTED"
	TriggerPolicyVlmRejected        = "POLICY_VLM_REJECTED"
	TriggerTamperOpticalOcclusion   = "TAMPER_OPTICAL_OCCLUSION"
	TriggerTamperCameraMoved        = "TAMPER_CAMERA_MOVED"
	TriggerTamperStreamLost         = "TAMPER_STREAM_LOST"
	TriggerTamperFeedFrozen         = "TAMPER_FEED_FROZEN"
)

var validTriggerReasons = map[string]bool{
	TriggerSuppressedByPolicy:       true,
	TriggerDefaultZoneWarning:       true,
	TriggerConfirmedZoneBreach:      true,
	TriggerVlmVerificationRequested: true,
	TriggerPolicyVlmRejected:        true,
	TriggerTamperOpticalOcclusion:   true,
	TriggerTamperCameraMoved:        true,
	TriggerTamperStreamLost:         true,
	TriggerTamperFeedFrozen:         true,
}

// CanonicalJSONBytes serializes v without HTML-escaping `<`, `>`, or `&`.
func CanonicalJSONBytes(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

type SignedEnvelope struct {
	Domain           string `json:"domain"`
	PayloadB64       string `json:"payload_b64"`
	SignatureEd25519 string `json:"signature_ed25519"`
}

type PolygonVertex struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

type PolygonZone struct {
	ZoneID            string          `json:"zone_id"`
	CameraID          string          `json:"camera_id"`
	DefaultAlertLevel uint8           `json:"default_alert_level"`
	MinDwellMs        uint64          `json:"min_dwell_ms"`
	Vertices          []PolygonVertex `json:"vertices"`
}

type CrossCameraCorroboration struct {
	CameraID string `json:"camera_id"`
	ZoneID   string `json:"zone_id"`
	WindowMs uint64 `json:"window_ms"`
}

type PolicyTarget struct {
	CameraID      string                    `json:"camera_id"`
	ZoneID        string                    `json:"zone_id"`
	TargetClasses []string                  `json:"target_classes"`
	Corroboration *CrossCameraCorroboration `json:"corroboration,omitempty"`
}

type PolicyAction struct {
	OnMatch      string  `json:"on_match"`
	VlmPrompt    *string `json:"vlm_prompt"`
	OnVlmTrue    *string `json:"on_vlm_true"`
	OnVlmFalse   *string `json:"on_vlm_false"`
	OnVlmTimeout *string `json:"on_vlm_timeout"`
}

// Policy mirrors `schemas/policy.schema.json` and `licenta_core_types::Policy`.
type Policy struct {
	SchemaVersion  string       `json:"schema_version"`
	PolicyID       string       `json:"policy_id"`
	NodeID         string       `json:"node_id"`
	Seq            uint64       `json:"seq"`
	IssuedAtMs     int64        `json:"issued_at_ms"`
	ExpiresAtMs    int64        `json:"expires_at_ms"`
	IssuedByTgID   int64        `json:"issued_by_tg_id"`
	Priority       uint32       `json:"priority"`
	OverrideTamper bool         `json:"override_tamper"`
	Target         PolicyTarget `json:"target"`
	Action         PolicyAction `json:"action"`
}

// NodeConfigBundle mirrors `schemas/config_bundle.schema.json` and `licenta_core_types::NodeConfigBundle`.
type NodeConfigBundle struct {
	SchemaVersion  string        `json:"schema_version"`
	NodeID         string        `json:"node_id"`
	BundleSeq      uint64        `json:"bundle_seq"`
	IssuedAtMs     int64         `json:"issued_at_ms"`
	Zones          []PolygonZone `json:"zones"`
	ActivePolicies []Policy      `json:"active_policies"`
}

type Detection struct {
	Class      string     `json:"class"`
	Confidence float32    `json:"confidence"`
	BBoxNorm   [4]float32 `json:"bbox_norm"`
}

type EventArtifacts struct {
	RoiSha256  *string `json:"roi_sha256"`
	ClipSha256 *string `json:"clip_sha256"`
}

// EdgeEvent mirrors `schemas/event.schema.json` and `licenta_core_types::EdgeEvent`.
type EdgeEvent struct {
	SchemaVersion string         `json:"schema_version"`
	EventID       string         `json:"event_id"`
	NodeID        string         `json:"node_id"`
	Seq           uint64         `json:"seq"`
	TimestampMs   int64          `json:"timestamp_ms"`
	CameraID      string         `json:"camera_id"`
	ZoneID        *string        `json:"zone_id"`
	AlertLevel    uint8          `json:"alert_level"`
	TriggerReason string         `json:"trigger_reason"`
	PolicyID      *string        `json:"policy_id"`
	Detections    []Detection    `json:"detections"`
	Artifacts     EventArtifacts `json:"artifacts"`
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ValidateEvent enforces structural and numeric invariants matching `schemas/event.schema.json`.
func ValidateEvent(e EdgeEvent) error {
	if e.SchemaVersion != SchemaVersionV2 {
		return fmt.Errorf("unsupported schema_version %q", e.SchemaVersion)
	}
	if len(strings.TrimSpace(e.EventID)) < 4 {
		return errors.New("event_id must be at least 4 non-whitespace characters")
	}
	if strings.TrimSpace(e.NodeID) == "" {
		return errors.New("node_id must not be empty")
	}
	if strings.TrimSpace(e.CameraID) == "" {
		return errors.New("camera_id must not be empty")
	}
	if e.ZoneID != nil && strings.TrimSpace(*e.ZoneID) == "" {
		return errors.New("zone_id when present must not be empty")
	}
	if e.PolicyID != nil && strings.TrimSpace(*e.PolicyID) == "" {
		return errors.New("policy_id when present must not be empty")
	}
	if e.Seq < 1 {
		return errors.New("seq must be >= 1")
	}
	if e.TimestampMs < 0 {
		return errors.New("timestamp_ms must be >= 0")
	}
	if e.AlertLevel > 3 {
		return fmt.Errorf("alert_level %d out of range [0, 3]", e.AlertLevel)
	}
	if !validTriggerReasons[e.TriggerReason] {
		return fmt.Errorf("invalid trigger_reason %q", e.TriggerReason)
	}
	if e.Detections == nil {
		return errors.New("detections array is required")
	}
	for i, det := range e.Detections {
		if strings.TrimSpace(det.Class) == "" {
			return fmt.Errorf("detections[%d].class must not be empty", i)
		}
		if !(det.Confidence >= 0 && det.Confidence <= 1) {
			return fmt.Errorf("detections[%d].confidence out of range [0, 1]", i)
		}
		x0, y0, x1, y1 := det.BBoxNorm[0], det.BBoxNorm[1], det.BBoxNorm[2], det.BBoxNorm[3]
		if !(x0 >= 0 && x0 < x1 && x1 <= 1) || !(y0 >= 0 && y0 < y1 && y1 <= 1) {
			return fmt.Errorf("detections[%d].bbox_norm must satisfy 0 <= x0 < x1 <= 1 and 0 <= y0 < y1 <= 1", i)
		}
	}
	if e.Artifacts.RoiSha256 != nil && !isLowerHexSHA256(*e.Artifacts.RoiSha256) {
		return errors.New("artifacts.roi_sha256 must be 64 lowercase hex characters")
	}
	if e.Artifacts.ClipSha256 != nil && !isLowerHexSHA256(*e.Artifacts.ClipSha256) {
		return errors.New("artifacts.clip_sha256 must be 64 lowercase hex characters")
	}
	return nil
}

// ValidateEventFreshness bounds event timestamps against clock skew and stale replays.
func ValidateEventFreshness(e EdgeEvent, nowMs, maxPastMs, maxFutureMs int64) error {
	if maxPastMs > 0 && e.TimestampMs < nowMs-maxPastMs {
		return fmt.Errorf("stale event timestamp %d (older than %d ms)", e.TimestampMs, maxPastMs)
	}
	if maxFutureMs > 0 && e.TimestampMs > nowMs+maxFutureMs {
		return fmt.Errorf("future event timestamp %d (ahead by > %d ms)", e.TimestampMs, maxFutureMs)
	}
	return nil
}

// ValidatePolygonZone validates normalized [0, 1] polygon coordinates, severity, dwell, and area.
func ValidatePolygonZone(z PolygonZone) error {
	if strings.TrimSpace(z.ZoneID) == "" {
		return errors.New("zone_id must not be empty")
	}
	if strings.TrimSpace(z.CameraID) == "" {
		return errors.New("camera_id must not be empty")
	}
	if z.DefaultAlertLevel != 1 && z.DefaultAlertLevel != 2 {
		return fmt.Errorf("default_alert_level %d must be 1 or 2", z.DefaultAlertLevel)
	}
	if z.MinDwellMs > MaxZoneDwellMs {
		return fmt.Errorf("min_dwell_ms %d exceeds %d", z.MinDwellMs, MaxZoneDwellMs)
	}
	if len(z.Vertices) < 3 || len(z.Vertices) > MaxPolygonVerts {
		return fmt.Errorf("polygon vertices count %d must be in [3, %d]", len(z.Vertices), MaxPolygonVerts)
	}
	for i, v := range z.Vertices {
		if math.IsNaN(v.X) || math.IsInf(v.X, 0) || math.IsNaN(v.Y) || math.IsInf(v.Y, 0) ||
			v.X < 0 || v.X > 1 || v.Y < 0 || v.Y > 1 {
			return fmt.Errorf("vertices[%d] must be finite within [0, 1]", i)
		}
	}
	var area2 float64
	n := len(z.Vertices)
	for i := 0; i < n; i++ {
		a := z.Vertices[i]
		b := z.Vertices[(i+1)%n]
		area2 += a.X*b.Y - b.X*a.Y
	}
	if math.Abs(0.5*area2) <= 1e-6 {
		return errors.New("polygon area must be non-zero")
	}
	return nil
}
