package telegram

import (
	"strings"
	"testing"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
)

func TestAuthorizerAllowsListedPositiveIDsOnly(t *testing.T) {
	auth := NewAuthorizer([]int64{0, -100, 123456, 987654})

	if !auth.IsAuthorized(123456) || !auth.IsAuthorized(987654) {
		t.Fatalf("expected allowlisted positive user IDs to be authorized")
	}
	for _, denied := range []int64{0, -1, -100, 555555} {
		if auth.IsAuthorized(denied) {
			t.Fatalf("expected user ID %d to be rejected", denied)
		}
	}
}

func TestFormatPolicyConfirmation(t *testing.T) {
	prompt := "Is the person carrying a box?"
	pol := contracts.Policy{
		SchemaVersion: contracts.SchemaVersionV2,
		PolicyID:      "pol_vlm_01",
		NodeID:        "rpi5-lab-01",
		Seq:           1,
		IssuedAtMs:    10_000,
		ExpiresAtMs:   190_000,
		Target: contracts.PolicyTarget{
			CameraID:      "cam_01",
			ZoneID:        "left_door",
			TargetClasses: []string{"person"},
			Corroboration: &contracts.CrossCameraCorroboration{
				CameraID: "cam_02",
				ZoneID:   "hallway",
				WindowMs: 4000,
			},
		},
		Action: contracts.PolicyAction{
			OnMatch:   contracts.ActionVlmVerify,
			VlmPrompt: &prompt,
		},
	}

	out := FormatPolicyConfirmation(pol)
	for _, want := range []string{
		"pol_vlm_01",
		"3m0s",
		`"left_door"`,
		"[cam_01]",
		"classes=[person]",
		"action=VLM_VERIFY",
		"corr=cam_02/hallway(4000ms)",
		`vlm_prompt="Is the person carrying a box?"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in confirmation %q", want, out)
		}
	}
}
