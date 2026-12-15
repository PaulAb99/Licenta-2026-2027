package storage

import (
	"fmt"
	"testing"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
)

func TestInMemoryStoreRingBufferAndCRUD(t *testing.T) {
	store := NewInMemoryStoreWithCapacity(3)
	for i := 1; i <= 5; i++ {
		if err := store.SaveEvent(contracts.EdgeEvent{
			SchemaVersion: contracts.SchemaVersionV2,
			EventID:       fmt.Sprintf("evt_%04d", i),
			NodeID:        "rpi5-lab-01",
			Seq:           uint64(i),
			CameraID:      "cam_01",
			TriggerReason: contracts.TriggerDefaultZoneWarning,
		}); err != nil {
			t.Fatalf("SaveEvent(%d): %v", i, err)
		}
	}

	recent := store.ListRecentEvents(10)
	if len(recent) != 3 {
		t.Fatalf("expected 3 buffered events, got %d", len(recent))
	}
	if recent[0].Seq != 5 || recent[1].Seq != 4 || recent[2].Seq != 3 {
		t.Fatalf("unexpected ring buffer order: %+v", recent)
	}

	z := contracts.PolygonZone{
		ZoneID:            "left_door",
		CameraID:          "cam_01",
		DefaultAlertLevel: 1,
		MinDwellMs:        500,
		Vertices:          []contracts.PolygonVertex{{X: 0.1, Y: 0.1}, {X: 0.9, Y: 0.1}, {X: 0.5, Y: 0.9}},
	}
	if err := store.SaveZone("rpi5-lab-01", z); err != nil {
		t.Fatalf("SaveZone: %v", err)
	}
	if len(store.ListZones("rpi5-lab-01")) != 1 {
		t.Fatalf("expected 1 zone")
	}
	if err := store.SaveCameraSnapshot("rpi5-lab-01", "cam_01", []byte{0xFF, 0xD8, 0xFF, 0xD9}); err != nil {
		t.Fatalf("SaveCameraSnapshot: %v", err)
	}
	if snap, ok := store.GetCameraSnapshot("rpi5-lab-01", "cam_01"); !ok || len(snap) != 4 {
		t.Fatalf("expected saved snapshot")
	}
}

func TestInMemoryStorePoliciesBundlesExpiryAndIsolation(t *testing.T) {
	store := NewInMemoryStore()
	now := int64(1_700_000_000_000)
	store.nowMs = func() int64 { return now }

	p1 := contracts.Policy{
		SchemaVersion: contracts.SchemaVersionV2,
		PolicyID:      "pol_node1_1",
		NodeID:        "rpi5-lab-01",
		Seq:           1,
		IssuedAtMs:    now,
		ExpiresAtMs:   now + 10_000,
		Target: contracts.PolicyTarget{
			CameraID:      "cam_01",
			ZoneID:        "left_door",
			TargetClasses: []string{"person"},
		},
		Action: contracts.PolicyAction{OnMatch: contracts.ActionSuppressLog},
	}
	p2 := p1
	p2.PolicyID = "pol_node2_1"
	p2.NodeID = "rpi5-lab-02"
	p2.ExpiresAtMs = now + 60_000

	if err := store.SavePolicy(p1); err != nil {
		t.Fatal(err)
	}
	if err := store.SavePolicy(p2); err != nil {
		t.Fatal(err)
	}

	if got := store.ListPolicies("rpi5-lab-01"); len(got) != 1 || got[0].PolicyID != "pol_node1_1" {
		t.Fatalf("unexpected filtered policies for node1: %+v", got)
	}
	if got := store.ListPolicies(""); len(got) != 2 {
		t.Fatalf("expected 2 total policies, got %d", len(got))
	}

	// Mutating returned slice must not mutate internal store state.
	listed := store.ListPolicies("rpi5-lab-01")
	listed[0].Target.TargetClasses[0] = "dog"
	if store.ListPolicies("rpi5-lab-01")[0].Target.TargetClasses[0] != "person" {
		t.Fatalf("ListPolicies leaked internal TargetClasses slice")
	}

	// Advance clock past p1 expiry and verify automatic purge.
	now += 10_001
	if got := store.ListPolicies("rpi5-lab-01"); len(got) != 0 {
		t.Fatalf("expected p1 to purge on expiry, got %d", len(got))
	}
	if got := store.ListPolicies("rpi5-lab-02"); len(got) != 1 {
		t.Fatalf("expected p2 to remain active, got %d", len(got))
	}

	nodeID, deleted := store.DeletePolicy("pol_node2_1")
	if !deleted || nodeID != "rpi5-lab-02" || len(store.ListPolicies("")) != 0 {
		t.Fatalf("unexpected DeletePolicy outcome: node=%q deleted=%v", nodeID, deleted)
	}

	env := contracts.SignedEnvelope{
		Domain:           contracts.DomainConfigBundle,
		PayloadB64:       "e30=",
		SignatureEd25519: "sig",
	}
	if err := store.SaveSignedBundle("rpi5-lab-01", env); err != nil {
		t.Fatal(err)
	}
	if got, ok := store.GetSignedBundle("rpi5-lab-01"); !ok || got != env {
		t.Fatalf("bundle round-trip mismatch: ok=%v got=%+v", ok, got)
	}

	// Recent events always return non-nil empty Detections slice.
	if err := store.SaveEvent(contracts.EdgeEvent{
		SchemaVersion: contracts.SchemaVersionV2,
		EventID:       "evt_empty_dets",
		NodeID:        "rpi5-lab-01",
		Seq:           1,
		CameraID:      "cam_01",
		TriggerReason: contracts.TriggerTamperStreamLost,
	}); err != nil {
		t.Fatal(err)
	}
	evts := store.ListRecentEvents(1)
	if len(evts) != 1 || evts[0].Detections == nil {
		t.Fatalf("expected non-nil Detections slice in ListRecentEvents, got %+v", evts)
	}
}
