package policy

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
)

const (
	MaxPolicyPriority        = 1000
	MinCorroborationWindowMs = 100
	MaxCorroborationWindowMs = 30000
	MaxVlmPromptRunes        = 512
)

var (
	ErrTamperOverrideForbidden = errors.New("policy cannot override Level 3 tamper protection")
	ErrInvalidTTL              = errors.New("policy TTL must be > 0 and <= 30 minutes")
	ErrUnknownTopologyID       = errors.New("policy references unregistered node, camera, or zone ID")
	ErrUnknownTargetClass      = errors.New("policy references unknown COCO-80 target class")
	ErrInvalidCorroboration    = errors.New("invalid cross-camera corroboration configuration")
	ErrInvalidAction           = errors.New("invalid policy action or VLM verification configuration")
)

// CameraTopology tracks registered zone IDs on a camera.
type CameraTopology struct {
	Zones map[string]bool
}

// NodeTopology describes all cameras and per-camera zones registered on one Edge node.
type NodeTopology struct {
	Cameras map[string]CameraTopology
}

// TopologyWhitelist tracks hierarchical node -> camera -> zone bindings so hallucinated
// or cross-camera LLM identifiers are rejected before signing.
type TopologyWhitelist struct {
	Nodes map[string]NodeTopology
}

// NewTopologyWhitelist returns an initialized empty TopologyWhitelist.
func NewTopologyWhitelist() TopologyWhitelist {
	return TopologyWhitelist{
		Nodes: make(map[string]NodeTopology),
	}
}

// RegisterZone binds a zone to a camera on nodeID.
func (t *TopologyWhitelist) RegisterZone(nodeID, cameraID, zoneID string) {
	if t.Nodes == nil {
		t.Nodes = make(map[string]NodeTopology)
	}
	node, ok := t.Nodes[nodeID]
	if !ok {
		node = NodeTopology{
			Cameras: make(map[string]CameraTopology),
		}
	}
	if node.Cameras == nil {
		node.Cameras = make(map[string]CameraTopology)
	}
	cam, ok := node.Cameras[cameraID]
	if !ok {
		cam = CameraTopology{Zones: make(map[string]bool)}
	}
	if cam.Zones == nil {
		cam.Zones = make(map[string]bool)
	}
	cam.Zones[zoneID] = true
	node.Cameras[cameraID] = cam
	t.Nodes[nodeID] = node
}

func isValidTerminalOutcome(action *string, allowSuppress bool) bool {
	if action == nil {
		return false
	}
	switch *action {
	case contracts.ActionAlertL1, contracts.ActionAlertL2:
		return true
	case contracts.ActionSuppressLog:
		return allowSuppress
	default:
		return false
	}
}

func ValidateBeforeSigning(p contracts.Policy, topo TopologyWhitelist) error {
	if p.SchemaVersion != contracts.SchemaVersionV2 {
		return fmt.Errorf("unsupported schema_version %q", p.SchemaVersion)
	}
	if len(strings.TrimSpace(p.PolicyID)) < 4 {
		return errors.New("policy_id must be at least 4 non-whitespace characters")
	}
	if strings.TrimSpace(p.NodeID) == "" {
		return errors.New("node_id must not be empty")
	}
	if p.Seq < 1 {
		return errors.New("seq must be >= 1")
	}
	if p.IssuedByTgID < 1 {
		return errors.New("issued_by_tg_id must be >= 1")
	}
	if p.Priority > MaxPolicyPriority {
		return fmt.Errorf("priority %d exceeds max %d", p.Priority, MaxPolicyPriority)
	}
	if p.OverrideTamper {
		return ErrTamperOverrideForbidden
	}
	if p.IssuedAtMs < 0 {
		return fmt.Errorf("%w: issued_at_ms must be >= 0", ErrInvalidTTL)
	}
	if p.ExpiresAtMs <= p.IssuedAtMs {
		return fmt.Errorf("%w: expires_at_ms must exceed issued_at_ms", ErrInvalidTTL)
	}
	ttl := p.ExpiresAtMs - p.IssuedAtMs
	if ttl > contracts.MaxPolicyTTLms {
		return fmt.Errorf("%w: got %d ms", ErrInvalidTTL, ttl)
	}

	node, ok := topo.Nodes[p.NodeID]
	if !ok {
		return fmt.Errorf("%w: node_id=%q", ErrUnknownTopologyID, p.NodeID)
	}
	cam, ok := node.Cameras[p.Target.CameraID]
	if !ok {
		return fmt.Errorf("%w: camera_id=%q", ErrUnknownTopologyID, p.Target.CameraID)
	}
	if !cam.Zones[p.Target.ZoneID] {
		return fmt.Errorf("%w: zone_id=%q on camera_id=%q", ErrUnknownTopologyID, p.Target.ZoneID, p.Target.CameraID)
	}

	if p.Target.Corroboration != nil {
		corr := p.Target.Corroboration
		if strings.TrimSpace(corr.CameraID) == "" || strings.TrimSpace(corr.ZoneID) == "" {
			return fmt.Errorf("%w: camera_id and zone_id required", ErrInvalidCorroboration)
		}
		if corr.CameraID == p.Target.CameraID && corr.ZoneID == p.Target.ZoneID {
			return fmt.Errorf("%w: cannot corroborate against the same camera and zone", ErrInvalidCorroboration)
		}
		if corr.WindowMs < MinCorroborationWindowMs || corr.WindowMs > MaxCorroborationWindowMs {
			return fmt.Errorf("%w: window_ms %d out of range [%d, %d]",
				ErrInvalidCorroboration, corr.WindowMs, MinCorroborationWindowMs, MaxCorroborationWindowMs)
		}
		corrCam, ok := node.Cameras[corr.CameraID]
		if !ok || !corrCam.Zones[corr.ZoneID] {
			return fmt.Errorf("%w: corroboration target %q/%q not registered", ErrUnknownTopologyID, corr.CameraID, corr.ZoneID)
		}
	}

	if len(p.Target.TargetClasses) == 0 {
		return errors.New("target_classes must not be empty")
	}
	for i, cls := range p.Target.TargetClasses {
		if strings.TrimSpace(cls) == "" {
			return fmt.Errorf("target_classes[%d] must not be blank", i)
		}
		if !contracts.IsValidCocoClass(cls) {
			return fmt.Errorf("%w: %q", ErrUnknownTargetClass, cls)
		}
	}

	switch p.Action.OnMatch {
	case contracts.ActionSuppressLog, contracts.ActionAlertL1, contracts.ActionAlertL2:
		return nil
	case contracts.ActionVlmVerify:
		if p.Action.VlmPrompt == nil {
			return fmt.Errorf("%w: missing vlm_prompt", ErrInvalidAction)
		}
		trimmedPrompt := strings.TrimSpace(*p.Action.VlmPrompt)
		if trimmedPrompt == "" || utf8.RuneCountInString(*p.Action.VlmPrompt) > MaxVlmPromptRunes {
			return fmt.Errorf("%w: vlm_prompt must be 1..%d chars", ErrInvalidAction, MaxVlmPromptRunes)
		}
		if !isValidTerminalOutcome(p.Action.OnVlmTrue, true) {
			return fmt.Errorf("%w: invalid on_vlm_true", ErrInvalidAction)
		}
		if !isValidTerminalOutcome(p.Action.OnVlmFalse, true) {
			return fmt.Errorf("%w: invalid on_vlm_false", ErrInvalidAction)
		}
		if !isValidTerminalOutcome(p.Action.OnVlmTimeout, false) {
			return fmt.Errorf("%w: on_vlm_timeout must be ALERT_L1 or ALERT_L2", ErrInvalidAction)
		}
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidAction, p.Action.OnMatch)
	}
}
