package policy

import (
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
)

func strPtr(s string) *string { return &s }

func buildTestTopology() TopologyWhitelist {
	topo := NewTopologyWhitelist()
	topo.RegisterZone("rpi5-lab-01", "cam_01", "left_door")
	topo.RegisterZone("rpi5-lab-01", "cam_02", "server_rack")
	return topo
}

func buildValidVlmPolicy() contracts.Policy {
	return contracts.Policy{
		SchemaVersion: contracts.SchemaVersionV2,
		PolicyID:      "pol_01",
		NodeID:        "rpi5-lab-01",
		Seq:           1,
		IssuedAtMs:    1000,
		ExpiresAtMs:   181000,
		IssuedByTgID:  42,
		Priority:      100,
		Target: contracts.PolicyTarget{
			CameraID:      "cam_01",
			ZoneID:        "left_door",
			TargetClasses: []string{"person"},
		},
		Action: contracts.PolicyAction{
			OnMatch:      contracts.ActionVlmVerify,
			VlmPrompt:    strPtr("Is the person carrying a box?"),
			OnVlmTrue:    strPtr(contracts.ActionSuppressLog),
			OnVlmFalse:   strPtr(contracts.ActionAlertL2),
			OnVlmTimeout: strPtr(contracts.ActionAlertL1),
		},
	}
}

func TestValidateBeforeSigning(t *testing.T) {
	topo := buildTestTopology()
	valid := buildValidVlmPolicy()

	if err := ValidateBeforeSigning(valid, topo); err != nil {
		t.Fatalf("expected valid policy, got %v", err)
	}

	t.Run("tamper_override_rejected", func(t *testing.T) {
		p := valid
		p.OverrideTamper = true
		if !errors.Is(ValidateBeforeSigning(p, topo), ErrTamperOverrideForbidden) {
			t.Fatalf("expected ErrTamperOverrideForbidden")
		}
	})

	t.Run("excess_ttl_and_overflow_rejected", func(t *testing.T) {
		p := valid
		p.ExpiresAtMs = valid.IssuedAtMs + contracts.MaxPolicyTTLms + 1
		if !errors.Is(ValidateBeforeSigning(p, topo), ErrInvalidTTL) {
			t.Fatalf("expected ErrInvalidTTL for excess TTL")
		}

		overflow := valid
		overflow.IssuedAtMs = -10
		overflow.ExpiresAtMs = math.MaxInt64
		if !errors.Is(ValidateBeforeSigning(overflow, topo), ErrInvalidTTL) {
			t.Fatalf("expected ErrInvalidTTL for negative issued_at_ms / overflow")
		}

		maxOverflow := valid
		maxOverflow.IssuedAtMs = 1000
		maxOverflow.ExpiresAtMs = math.MaxInt64
		if !errors.Is(ValidateBeforeSigning(maxOverflow, topo), ErrInvalidTTL) {
			t.Fatalf("expected ErrInvalidTTL for MaxInt64 expires_at_ms")
		}
	})

	t.Run("unknown_and_cross_camera_zone_mismatch_rejected", func(t *testing.T) {
		hallucinatedZone := valid
		hallucinatedZone.Target.ZoneID = "nonexistent_roof_hatch"
		if !errors.Is(ValidateBeforeSigning(hallucinatedZone, topo), ErrUnknownTopologyID) {
			t.Fatalf("expected ErrUnknownTopologyID")
		}

		crossCam := valid
		crossCam.Target.CameraID = "cam_02"
		crossCam.Target.ZoneID = "left_door" // belongs to cam_01, not cam_02
		if !errors.Is(ValidateBeforeSigning(crossCam, topo), ErrUnknownTopologyID) {
			t.Fatalf("expected ErrUnknownTopologyID for cross-camera zone mismatch")
		}
	})

	t.Run("coco_class_whitelist_and_corroboration_enforced", func(t *testing.T) {
		badClass := valid
		badClass.Target.TargetClasses = []string{"drone"}
		if !errors.Is(ValidateBeforeSigning(badClass, topo), ErrUnknownTargetClass) {
			t.Fatalf("expected ErrUnknownTargetClass for non-COCO label")
		}

		goodCorr := valid
		goodCorr.Target.Corroboration = &contracts.CrossCameraCorroboration{
			CameraID: "cam_02",
			ZoneID:   "server_rack",
			WindowMs: 5000,
		}
		if err := ValidateBeforeSigning(goodCorr, topo); err != nil {
			t.Fatalf("expected valid cross-camera corroboration, got %v", err)
		}

		selfCorr := valid
		selfCorr.Target.Corroboration = &contracts.CrossCameraCorroboration{
			CameraID: "cam_01",
			ZoneID:   "left_door",
			WindowMs: 5000,
		}
		if !errors.Is(ValidateBeforeSigning(selfCorr, topo), ErrInvalidCorroboration) {
			t.Fatalf("expected ErrInvalidCorroboration for self-corroboration")
		}

		unknownCorr := valid
		unknownCorr.Target.Corroboration = &contracts.CrossCameraCorroboration{
			CameraID: "cam_99",
			ZoneID:   "ghost",
			WindowMs: 5000,
		}
		if !errors.Is(ValidateBeforeSigning(unknownCorr, topo), ErrUnknownTopologyID) {
			t.Fatalf("expected ErrUnknownTopologyID for unregistered corroboration target")
		}
	})

	t.Run("vlm_outcomes_and_fail_open_timeout_rejected", func(t *testing.T) {
		failOpen := valid
		failOpen.Action.OnVlmTimeout = strPtr(contracts.ActionSuppressLog)
		if !errors.Is(ValidateBeforeSigning(failOpen, topo), ErrInvalidAction) {
			t.Fatalf("expected ErrInvalidAction for fail-open on_vlm_timeout=SUPPRESS_LOG")
		}

		chained := valid
		chained.Action.OnVlmTrue = strPtr(contracts.ActionVlmVerify)
		if !errors.Is(ValidateBeforeSigning(chained, topo), ErrInvalidAction) {
			t.Fatalf("expected ErrInvalidAction for VLM_VERIFY chaining")
		}

		missingOutcome := valid
		missingOutcome.Action.OnVlmFalse = nil
		if !errors.Is(ValidateBeforeSigning(missingOutcome, topo), ErrInvalidAction) {
			t.Fatalf("expected ErrInvalidAction when on_vlm_false is nil")
		}

		longPrompt := valid
		longPrompt.Action.VlmPrompt = strPtr(strings.Repeat("a", MaxVlmPromptRunes+1))
		if !errors.Is(ValidateBeforeSigning(longPrompt, topo), ErrInvalidAction) {
			t.Fatalf("expected ErrInvalidAction for oversized vlm_prompt")
		}
	})

	t.Run("field_invariants", func(t *testing.T) {
		blankClass := valid
		blankClass.Target.TargetClasses = []string{"person", " "}
		if ValidateBeforeSigning(blankClass, topo) == nil {
			t.Fatalf("expected error for blank target_classes entry")
		}

		badSeq := valid
		badSeq.Seq = 0
		if ValidateBeforeSigning(badSeq, topo) == nil {
			t.Fatalf("expected error for seq == 0")
		}

		badPriority := valid
		badPriority.Priority = MaxPolicyPriority + 1
		if ValidateBeforeSigning(badPriority, topo) == nil {
			t.Fatalf("expected error for priority > 1000")
		}
	})
}
