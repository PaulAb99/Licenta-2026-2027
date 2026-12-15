package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
	"github.com/licenta-2026-2027/cloud/internal/policy"
	"github.com/licenta-2026-2027/cloud/internal/security"
	"github.com/licenta-2026-2027/cloud/internal/storage"
)

func TestServerSignedEventBundleSyncAndSnapshotLifecycle(t *testing.T) {
	edgePub, edgePriv := security.KeyFromSeedString("test-edge-node")
	cloudPub, cloudPriv := security.KeyFromSeedString("test-cloud-key")

	topo := policy.NewTopologyWhitelist()
	topo.RegisterZone("rpi5-lab-01", "cam_01", "left_door")

	bundleSeqs, err := security.NewSeqStore("")
	if err != nil {
		t.Fatalf("NewSeqStore: %v", err)
	}
	policySeqs, err := security.NewSeqStore("")
	if err != nil {
		t.Fatalf("NewSeqStore (policy): %v", err)
	}

	store := storage.NewInMemoryStore()
	_ = store.SaveZone("rpi5-lab-01", contracts.PolygonZone{
		ZoneID:            "left_door",
		CameraID:          "cam_01",
		DefaultAlertLevel: 1,
		Vertices: []contracts.PolygonVertex{
			{X: 0.2, Y: 0.2},
			{X: 0.8, Y: 0.2},
			{X: 0.8, Y: 0.9},
		},
	})

	cp := &controlPlane{
		store:           store,
		replayGuard:     security.NewReplayGuard([]string{"rpi5-lab-01"}),
		bundleSeqs:      bundleSeqs,
		nodeKeys:        map[string]ed25519.PublicKey{"rpi5-lab-01": edgePub},
		maxEventAgeMs:   300_000,
		maxFutureSkewMs: 5_000,
		cloudPriv:       cloudPriv,
		topo:            topo,
		policySeqs:      policySeqs,
	}
	if _, err := cp.rebuildAndSaveBundle("rpi5-lab-01"); err != nil {
		t.Fatalf("initial bundle: %v", err)
	}
	mux := cp.buildMux("")

	evt := contracts.EdgeEvent{
		SchemaVersion: contracts.SchemaVersionV2,
		EventID:       "evt_test_0001",
		NodeID:        "rpi5-lab-01",
		Seq:           1,
		TimestampMs:   time.Now().UnixMilli(),
		CameraID:      "cam_01",
		AlertLevel:    2,
		TriggerReason: contracts.TriggerConfirmedZoneBreach,
		Detections: []contracts.Detection{
			{Class: "person", Confidence: 0.9, BBoxNorm: [4]float32{0, 0.2, 1, 0.9}},
		},
	}
	raw, _ := contracts.CanonicalJSONBytes(evt)
	env, _ := security.SignEnvelope(edgePriv, contracts.DomainEvent, raw)
	envBody, _ := json.Marshal(env)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/events", bytes.NewReader(envBody)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d: %s", rec.Code, rec.Body.String())
	}

	// Replay of same envelope must return 409 Conflict.
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/events", bytes.NewReader(envBody)))
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on replay, got %d", rec2.Code)
	}

	// Wrong domain must be rejected as 400.
	wrongDomEnv, _ := security.SignEnvelope(edgePriv, contracts.DomainPolicy, raw)
	wrongBody, _ := json.Marshal(wrongDomEnv)
	recDom := httptest.NewRecorder()
	mux.ServeHTTP(recDom, httptest.NewRequest(http.MethodPost, "/api/events", bytes.NewReader(wrongBody)))
	if recDom.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on wrong domain, got %d", recDom.Code)
	}

	// Create policy and verify signed NodeConfigBundle updates atomically.
	polReq := `{
		"node_id": "rpi5-lab-01",
		"issued_by_tg_id": 123,
		"priority": 100,
		"target": {"camera_id": "cam_01", "zone_id": "left_door", "target_classes": ["person"]},
		"action": {"on_match": "SUPPRESS_LOG"}
	}`
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, httptest.NewRequest(http.MethodPost, "/api/policies", bytes.NewBufferString(polReq)))
	if rec3.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", rec3.Code, rec3.Body.String())
	}
	var createResp struct {
		Policy contracts.Policy `json:"policy"`
	}
	if err := json.Unmarshal(rec3.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode create policy response: %v", err)
	}

	fetchBundle := func() contracts.NodeConfigBundle {
		recB := httptest.NewRecorder()
		mux.ServeHTTP(recB, httptest.NewRequest(http.MethodGet, "/api/nodes/rpi5-lab-01/bundle", nil))
		if recB.Code != http.StatusOK {
			t.Fatalf("expected 200 for node bundle, got %d", recB.Code)
		}
		var bEnv contracts.SignedEnvelope
		if err := json.Unmarshal(recB.Body.Bytes(), &bEnv); err != nil {
			t.Fatalf("unmarshal bundle envelope: %v", err)
		}
		bPayload, err := security.VerifyEnvelope(cloudPub, contracts.DomainConfigBundle, bEnv)
		if err != nil {
			t.Fatalf("VerifyEnvelope on node bundle failed: %v", err)
		}
		var bundle contracts.NodeConfigBundle
		if err := json.Unmarshal(bPayload, &bundle); err != nil {
			t.Fatalf("unmarshal NodeConfigBundle: %v", err)
		}
		return bundle
	}

	b1 := fetchBundle()
	if b1.BundleSeq != 2 || len(b1.ActivePolicies) != 1 {
		t.Fatalf("expected bundle_seq=2 with 1 active policy, got seq=%d count=%d", b1.BundleSeq, len(b1.ActivePolicies))
	}

	// Delete policy and verify bundle_seq advances and active_policies becomes empty.
	recDel := httptest.NewRecorder()
	mux.ServeHTTP(recDel, httptest.NewRequest(http.MethodDelete, "/api/policies/"+createResp.Policy.PolicyID, nil))
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete policy, got %d: %s", recDel.Code, recDel.Body.String())
	}
	b2 := fetchBundle()
	if b2.BundleSeq != 3 || len(b2.ActivePolicies) != 0 {
		t.Fatalf("expected bundle_seq=3 with 0 active policies after revocation, got seq=%d count=%d", b2.BundleSeq, len(b2.ActivePolicies))
	}

	// Upload and fetch camera reference snapshot.
	fakeJpg := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9}
	recUp := httptest.NewRecorder()
	mux.ServeHTTP(recUp, httptest.NewRequest(http.MethodPost, "/api/nodes/rpi5-lab-01/cameras/cam_01/snapshot", bytes.NewReader(fakeJpg)))
	if recUp.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on snapshot upload, got %d: %s", recUp.Code, recUp.Body.String())
	}
	recSnap := httptest.NewRecorder()
	mux.ServeHTTP(recSnap, httptest.NewRequest(http.MethodGet, "/api/nodes/rpi5-lab-01/cameras/cam_01/snapshot.jpg", nil))
	if recSnap.Code != http.StatusOK || !bytes.Equal(recSnap.Body.Bytes(), fakeJpg) {
		t.Fatalf("snapshot round-trip mismatch: code=%d len=%d", recSnap.Code, recSnap.Body.Len())
	}
}

func TestRequireAuthStrictBearerAndNodeFilter(t *testing.T) {
	_, cloudPriv := security.KeyFromSeedString("test-cloud-auth")
	topo := policy.NewTopologyWhitelist()
	topo.RegisterZone("rpi5-lab-01", "cam_01", "left_door")
	bundleSeqs, _ := security.NewSeqStore("")
	policySeqs, _ := security.NewSeqStore("")
	store := storage.NewInMemoryStore()
	_ = store.SaveZone("rpi5-lab-01", contracts.PolygonZone{
		ZoneID:            "left_door",
		CameraID:          "cam_01",
		DefaultAlertLevel: 1,
		Vertices: []contracts.PolygonVertex{
			{X: 0.2, Y: 0.2},
			{X: 0.8, Y: 0.2},
			{X: 0.8, Y: 0.9},
		},
	})
	cp := &controlPlane{
		store:       store,
		replayGuard: security.NewReplayGuard([]string{"rpi5-lab-01"}),
		bundleSeqs:  bundleSeqs,
		policySeqs:  policySeqs,
		nodeKeys:    map[string]ed25519.PublicKey{},
		apiToken:    "secret-tok",
		cloudPriv:   cloudPriv,
		topo:        topo,
	}
	mux := cp.buildMux("")

	recNoHdr := httptest.NewRecorder()
	mux.ServeHTTP(recNoHdr, httptest.NewRequest(http.MethodGet, "/api/zones", nil))
	if recNoHdr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Authorization header, got %d", recNoHdr.Code)
	}

	reqRaw := httptest.NewRequest(http.MethodGet, "/api/zones", nil)
	reqRaw.Header.Set("Authorization", "secret-tok")
	recRaw := httptest.NewRecorder()
	mux.ServeHTTP(recRaw, reqRaw)
	if recRaw.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer prefix, got %d", recRaw.Code)
	}

	reqOther := httptest.NewRequest(http.MethodGet, "/api/zones?node_id=other-node", nil)
	reqOther.Header.Set("Authorization", "Bearer secret-tok")
	recOther := httptest.NewRecorder()
	mux.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK {
		t.Fatalf("expected 200 on filtered zones, got %d", recOther.Code)
	}
	var otherZones []contracts.PolygonZone
	if err := json.Unmarshal(recOther.Body.Bytes(), &otherZones); err != nil || len(otherZones) != 0 {
		t.Fatalf("expected 0 zones for other-node, got %d err=%v", len(otherZones), err)
	}

	reqMatch := httptest.NewRequest(http.MethodGet, "/api/zones?node_id=rpi5-lab-01", nil)
	reqMatch.Header.Set("Authorization", "Bearer secret-tok")
	recMatch := httptest.NewRecorder()
	mux.ServeHTTP(recMatch, reqMatch)
	if recMatch.Code != http.StatusOK {
		t.Fatalf("expected 200 on matching node zones, got %d", recMatch.Code)
	}
	var matchZones []contracts.PolygonZone
	if err := json.Unmarshal(recMatch.Body.Bytes(), &matchZones); err != nil || len(matchZones) != 1 {
		t.Fatalf("expected 1 zone for rpi5-lab-01, got %d err=%v", len(matchZones), err)
	}
}

func TestPolicyTimeBoundsNullDetectionsAndZoneUpdate(t *testing.T) {
	edgePub, edgePriv := security.KeyFromSeedString("test-edge-bounds")
	cloudPub, cloudPriv := security.KeyFromSeedString("test-cloud-bounds")
	topo := policy.NewTopologyWhitelist()
	topo.RegisterZone("rpi5-lab-01", "cam_01", "left_door")
	bundleSeqs, _ := security.NewSeqStore("")
	policySeqs, _ := security.NewSeqStore("")
	store := storage.NewInMemoryStore()
	_ = store.SaveZone("rpi5-lab-01", contracts.PolygonZone{
		ZoneID:            "left_door",
		CameraID:          "cam_01",
		DefaultAlertLevel: 1,
		Vertices: []contracts.PolygonVertex{
			{X: 0.2, Y: 0.2},
			{X: 0.8, Y: 0.2},
			{X: 0.8, Y: 0.9},
		},
	})
	cp := &controlPlane{
		store:           store,
		replayGuard:     security.NewReplayGuard([]string{"rpi5-lab-01"}),
		bundleSeqs:      bundleSeqs,
		policySeqs:      policySeqs,
		nodeKeys:        map[string]ed25519.PublicKey{"rpi5-lab-01": edgePub},
		maxEventAgeMs:   300_000,
		maxFutureSkewMs: 5_000,
		cloudPriv:       cloudPriv,
		topo:            topo,
	}
	if _, err := cp.rebuildAndSaveBundle("rpi5-lab-01"); err != nil {
		t.Fatal(err)
	}
	mux := cp.buildMux("")

	// 1. Expired policy rejected without burning a sequence number.
	now := time.Now().UnixMilli()
	expiredReq, _ := json.Marshal(map[string]any{
		"node_id":         "rpi5-lab-01",
		"issued_by_tg_id": 123,
		"issued_at_ms":    now - 10_000,
		"expires_at_ms":   now - 1_000,
		"priority":        50,
		"target":          map[string]any{"camera_id": "cam_01", "zone_id": "left_door", "target_classes": []string{"person"}},
		"action":          map[string]any{"on_match": "ALERT_L1"},
	})
	recExp := httptest.NewRecorder()
	mux.ServeHTTP(recExp, httptest.NewRequest(http.MethodPost, "/api/policies", bytes.NewReader(expiredReq)))
	if recExp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for expired policy, got %d", recExp.Code)
	}
	if got := policySeqs.PeekNext("rpi5-lab-01"); got != 1 {
		t.Fatalf("expected policySeqs PeekNext to stay 1, got %d", got)
	}

	// 2. PUT /api/zones registers a second camera/zone and advances bundle_seq.
	zoneReq := `{"node_id":"rpi5-lab-01","zone_id":"rack","camera_id":"cam_02","default_alert_level":2,"min_dwell_ms":1000,"vertices":[{"x":0.1,"y":0.1},{"x":0.9,"y":0.1},{"x":0.9,"y":0.9}]}`
	recZone := httptest.NewRecorder()
	mux.ServeHTTP(recZone, httptest.NewRequest(http.MethodPut, "/api/zones", bytes.NewBufferString(zoneReq)))
	if recZone.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT /api/zones, got %d: %s", recZone.Code, recZone.Body.String())
	}
	recB := httptest.NewRecorder()
	mux.ServeHTTP(recB, httptest.NewRequest(http.MethodGet, "/api/nodes/rpi5-lab-01/bundle", nil))
	var bEnv contracts.SignedEnvelope
	if err := json.Unmarshal(recB.Body.Bytes(), &bEnv); err != nil {
		t.Fatal(err)
	}
	bRaw, err := security.VerifyEnvelope(cloudPub, contracts.DomainConfigBundle, bEnv)
	if err != nil {
		t.Fatal(err)
	}
	var bundle contracts.NodeConfigBundle
	if err := json.Unmarshal(bRaw, &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.BundleSeq != 2 || len(bundle.Zones) != 2 {
		t.Fatalf("expected bundle_seq=2 and 2 zones, got seq=%d zones=%d", bundle.BundleSeq, len(bundle.Zones))
	}

	// 3. Missing/null detections rejected on ingest, empty array accepted & returned non-null.
	nullEvt := contracts.EdgeEvent{
		SchemaVersion: contracts.SchemaVersionV2,
		EventID:       "evt_null_0001",
		NodeID:        "rpi5-lab-01",
		Seq:           1,
		TimestampMs:   now,
		CameraID:      "cam_01",
		AlertLevel:    3,
		TriggerReason: contracts.TriggerTamperStreamLost,
	}
	nullRaw, _ := contracts.CanonicalJSONBytes(nullEvt)
	nullEnv, _ := security.SignEnvelope(edgePriv, contracts.DomainEvent, nullRaw)
	nullBody, _ := json.Marshal(nullEnv)
	recNull := httptest.NewRecorder()
	mux.ServeHTTP(recNull, httptest.NewRequest(http.MethodPost, "/api/events", bytes.NewReader(nullBody)))
	if recNull.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when detections is null, got %d", recNull.Code)
	}

	emptyEvt := nullEvt
	emptyEvt.EventID = "evt_empty_0001"
	emptyEvt.Detections = []contracts.Detection{}
	emptyRaw, _ := contracts.CanonicalJSONBytes(emptyEvt)
	emptyEnv, _ := security.SignEnvelope(edgePriv, contracts.DomainEvent, emptyRaw)
	emptyBody, _ := json.Marshal(emptyEnv)
	recEmpty := httptest.NewRecorder()
	mux.ServeHTTP(recEmpty, httptest.NewRequest(http.MethodPost, "/api/events", bytes.NewReader(emptyBody)))
	if recEmpty.Code != http.StatusAccepted {
		t.Fatalf("expected 202 when detections is [], got %d: %s", recEmpty.Code, recEmpty.Body.String())
	}
	recEvts := httptest.NewRecorder()
	mux.ServeHTTP(recEvts, httptest.NewRequest(http.MethodGet, "/api/events", nil))
	if !bytes.Contains(recEvts.Body.Bytes(), []byte(`"detections":[]`)) {
		t.Fatalf("expected non-null empty detections array in GET /api/events, got: %s", recEvts.Body.String())
	}
}
