package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
	"github.com/licenta-2026-2027/cloud/internal/policy"
	"github.com/licenta-2026-2027/cloud/internal/security"
	"github.com/licenta-2026-2027/cloud/internal/storage"
)

const (
	maxEventBodyBytes       = 1 << 20 // 1 MiB
	maxPolicyBodyBytes      = 64 << 10
	maxSnapshotBodyBytes    = 2 << 20 // 2 MiB
	maxPolicyFutureSkewMs   = 30_000
	defaultPolicyTTLMs      = 120_000
	defaultReplayWindowDays = 50
)

type controlPlane struct {
	store            storage.Repository
	replayGuard      *security.ReplayGuard
	bundleSeqs       *security.SeqStore
	nodeKeys         map[string]ed25519.PublicKey
	devAllowUnsigned bool
	maxEventAgeMs    int64
	maxFutureSkewMs  int64
	apiToken         string

	cloudPriv  ed25519.PrivateKey
	topoMu     sync.RWMutex
	topo       policy.TopologyWhitelist
	polSeqMu   sync.Mutex
	policySeqs *security.SeqStore
	bundleMu   sync.Mutex
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return maxBytesErr
		}
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON payload")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := contracts.CanonicalJSONBytes(v)
	if err != nil {
		http.Error(w, "internal serialization error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(append(data, '\n')); err != nil {
		log.Printf("write response failed: %v", err)
	}
}

func serveStaticFile(filePath, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f, err := os.Open(filePath)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()

		info, err := f.Stat()
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		http.ServeContent(w, r, info.Name(), info.ModTime(), f)
	}
}

func (cp *controlPlane) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cp.apiToken != "" {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(cp.apiToken)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

func (cp *controlPlane) rebuildAndSaveBundle(nodeID string) (contracts.SignedEnvelope, error) {
	cp.bundleMu.Lock()
	defer cp.bundleMu.Unlock()

	seq, err := cp.bundleSeqs.Next(nodeID)
	if err != nil {
		return contracts.SignedEnvelope{}, err
	}
	bundle := contracts.NodeConfigBundle{
		SchemaVersion:  contracts.SchemaVersionV2,
		NodeID:         nodeID,
		BundleSeq:      seq,
		IssuedAtMs:     time.Now().UnixMilli(),
		Zones:          cp.store.ListZones(nodeID),
		ActivePolicies: cp.store.ListPolicies(nodeID),
	}
	raw, err := contracts.CanonicalJSONBytes(bundle)
	if err != nil {
		return contracts.SignedEnvelope{}, err
	}
	env, err := security.SignEnvelope(cp.cloudPriv, contracts.DomainConfigBundle, raw)
	if err != nil {
		return contracts.SignedEnvelope{}, err
	}
	if err := cp.store.SaveSignedBundle(nodeID, env); err != nil {
		return contracts.SignedEnvelope{}, err
	}
	return env, nil
}

func (cp *controlPlane) handleIngestEvent(w http.ResponseWriter, r *http.Request) {
	var env contracts.SignedEnvelope
	if err := decodeStrictJSON(w, r, maxEventBodyBytes, &env); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			http.Error(w, "event payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid SignedEnvelope JSON", http.StatusBadRequest)
		return
	}

	if env.Domain != contracts.DomainEvent {
		http.Error(w, "invalid envelope domain", http.StatusBadRequest)
		return
	}
	rawPayload, err := base64.StdEncoding.Strict().DecodeString(env.PayloadB64)
	if err != nil {
		http.Error(w, "invalid base64 payload_b64", http.StatusBadRequest)
		return
	}

	var evt contracts.EdgeEvent
	dec := json.NewDecoder(bytes.NewReader(rawPayload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&evt); err != nil {
		http.Error(w, "invalid EdgeEvent payload", http.StatusBadRequest)
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		http.Error(w, "unexpected trailing payload bytes", http.StatusBadRequest)
		return
	}

	if err := contracts.ValidateEvent(evt); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := contracts.ValidateEventFreshness(evt, time.Now().UnixMilli(), cp.maxEventAgeMs, cp.maxFutureSkewMs); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	pub, hasKey := cp.nodeKeys[evt.NodeID]
	if !hasKey && !cp.devAllowUnsigned {
		http.Error(w, "unregistered edge node or missing public key", http.StatusUnauthorized)
		return
	}
	if hasKey {
		if _, err := security.VerifyEnvelope(pub, contracts.DomainEvent, env); err != nil {
			http.Error(w, "invalid event envelope signature", http.StatusUnauthorized)
			return
		}
	}

	// Anti-replay state is checked and committed only after signature verification succeeds.
	if err := cp.replayGuard.Accept(evt.NodeID, evt.Seq); err != nil {
		switch {
		case errors.Is(err, security.ErrUnknownNode):
			http.Error(w, err.Error(), http.StatusForbidden)
		case errors.Is(err, security.ErrReplayDetected):
			http.Error(w, err.Error(), http.StatusConflict)
		default:
			http.Error(w, "failed to persist anti-replay state", http.StatusInternalServerError)
		}
		return
	}

	if err := cp.store.SaveEvent(evt); err != nil {
		http.Error(w, "failed to persist event", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (cp *controlPlane) handleGetNodeBundle(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("node_id"))
	if nodeID == "" {
		http.Error(w, "missing node_id", http.StatusBadRequest)
		return
	}
	env, ok := cp.store.GetSignedBundle(nodeID)
	if !ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, env)
}

func (cp *controlPlane) handleUploadSnapshot(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("node_id"))
	cameraID := strings.TrimSpace(r.PathValue("camera_id"))
	if nodeID == "" || cameraID == "" {
		http.Error(w, "missing node_id or camera_id", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSnapshotBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			http.Error(w, "snapshot exceeds 2 MiB", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "failed to read snapshot", http.StatusBadRequest)
		return
	}
	if len(data) < 4 || data[0] != 0xFF || data[1] != 0xD8 {
		http.Error(w, "payload must be JPEG", http.StatusBadRequest)
		return
	}
	if err := cp.store.SaveCameraSnapshot(nodeID, cameraID, data); err != nil {
		http.Error(w, "failed to save snapshot", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (cp *controlPlane) handleGetSnapshot(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("node_id"))
	cameraID := strings.TrimSpace(r.PathValue("camera_id"))
	if nodeID == "" || cameraID == "" {
		http.Error(w, "missing node_id or camera_id", http.StatusBadRequest)
		return
	}
	data, ok := cp.store.GetCameraSnapshot(nodeID, cameraID)
	if !ok {
		http.Error(w, "snapshot not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (cp *controlPlane) handleUpsertZone(w http.ResponseWriter, r *http.Request) {
	type zoneReq struct {
		NodeID            string                    `json:"node_id"`
		ZoneID            string                    `json:"zone_id"`
		CameraID          string                    `json:"camera_id"`
		DefaultAlertLevel uint8                     `json:"default_alert_level"`
		MinDwellMs        uint64                    `json:"min_dwell_ms"`
		Vertices          []contracts.PolygonVertex `json:"vertices"`
	}
	var req zoneReq
	if err := decodeStrictJSON(w, r, maxPolicyBodyBytes, &req); err != nil {
		http.Error(w, "invalid zone JSON", http.StatusBadRequest)
		return
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		nodeID = "rpi5-lab-01"
	}
	level := req.DefaultAlertLevel
	if level == 0 {
		level = 1
	}
	z := contracts.PolygonZone{
		ZoneID:            req.ZoneID,
		CameraID:          req.CameraID,
		DefaultAlertLevel: level,
		MinDwellMs:        req.MinDwellMs,
		Vertices:          req.Vertices,
	}
	if err := contracts.ValidatePolygonZone(z); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := cp.store.SaveZone(nodeID, z); err != nil {
		http.Error(w, "failed to save zone", http.StatusInternalServerError)
		return
	}
	cp.topoMu.Lock()
	cp.topo.RegisterZone(nodeID, z.CameraID, z.ZoneID)
	cp.topoMu.Unlock()

	if _, err := cp.rebuildAndSaveBundle(nodeID); err != nil {
		http.Error(w, "failed to sign node config bundle", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, z)
}

func (cp *controlPlane) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	var pol contracts.Policy
	if err := decodeStrictJSON(w, r, maxPolicyBodyBytes, &pol); err != nil {
		http.Error(w, "invalid policy JSON", http.StatusBadRequest)
		return
	}
	now := time.Now().UnixMilli()
	if pol.IssuedAtMs == 0 {
		pol.IssuedAtMs = now
	}
	if pol.ExpiresAtMs == 0 {
		pol.ExpiresAtMs = pol.IssuedAtMs + defaultPolicyTTLMs
	}
	if strings.TrimSpace(pol.SchemaVersion) == "" {
		pol.SchemaVersion = contracts.SchemaVersionV2
	}
	if pol.IssuedAtMs > now+maxPolicyFutureSkewMs {
		http.Error(w, "policy issued_at_ms too far in the future", http.StatusBadRequest)
		return
	}
	if pol.ExpiresAtMs <= now {
		http.Error(w, "policy expires_at_ms is already in the past", http.StatusBadRequest)
		return
	}

	cp.polSeqMu.Lock()
	defer cp.polSeqMu.Unlock()
	pol.Seq = cp.policySeqs.PeekNext(pol.NodeID)

	if strings.TrimSpace(pol.PolicyID) == "" {
		pol.PolicyID = fmt.Sprintf("pol_%s_%d", pol.NodeID, pol.Seq)
	}

	cp.topoMu.RLock()
	err := policy.ValidateBeforeSigning(pol, cp.topo)
	cp.topoMu.RUnlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	committedSeq, err := cp.policySeqs.Next(pol.NodeID)
	if err != nil {
		http.Error(w, "failed to persist policy sequence", http.StatusInternalServerError)
		return
	}
	pol.Seq = committedSeq

	if err := cp.store.SavePolicy(pol); err != nil {
		http.Error(w, "failed to persist policy", http.StatusInternalServerError)
		return
	}
	env, err := cp.rebuildAndSaveBundle(pol.NodeID)
	if err != nil {
		http.Error(w, "failed to sign node config bundle", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"policy":          pol,
		"bundle_envelope": env,
	})
}

func (cp *controlPlane) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if strings.TrimSpace(id) == "" {
		http.Error(w, "missing policy id", http.StatusBadRequest)
		return
	}
	nodeID, deleted := cp.store.DeletePolicy(id)
	if !deleted {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}
	if _, err := cp.rebuildAndSaveBundle(nodeID); err != nil {
		http.Error(w, "failed to rebuild node config bundle", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": id})
}

func (cp *controlPlane) buildMux(webDir string) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "cloud-control-plane", "schema": contracts.SchemaVersionV2})
	})
	mux.HandleFunc("GET /api/nodes/{node_id}/bundle", cp.requireAuth(cp.handleGetNodeBundle))
	mux.HandleFunc("POST /api/nodes/{node_id}/cameras/{camera_id}/snapshot", cp.requireAuth(cp.handleUploadSnapshot))
	mux.HandleFunc("GET /api/nodes/{node_id}/cameras/{camera_id}/snapshot.jpg", cp.requireAuth(cp.handleGetSnapshot))
	mux.HandleFunc("GET /api/policies", cp.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, cp.store.ListPolicies(strings.TrimSpace(r.URL.Query().Get("node_id"))))
	}))
	mux.HandleFunc("POST /api/policies", cp.requireAuth(cp.handleCreatePolicy))
	mux.HandleFunc("DELETE /api/policies/{id}", cp.requireAuth(cp.handleDeletePolicy))
	mux.HandleFunc("GET /api/zones", cp.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, cp.store.ListZones(strings.TrimSpace(r.URL.Query().Get("node_id"))))
	}))
	mux.HandleFunc("PUT /api/zones", cp.requireAuth(cp.handleUpsertZone))
	mux.HandleFunc("GET /api/events", cp.requireAuth(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, cp.store.ListRecentEvents(defaultReplayWindowDays))
	}))
	mux.HandleFunc("POST /api/events", cp.handleIngestEvent)

	if webDir != "" {
		indexPath := filepath.Join(webDir, "index.html")
		mux.HandleFunc("GET /{$}", serveStaticFile(indexPath, "text/html; charset=utf-8"))
		mux.HandleFunc("GET /index.html", serveStaticFile(indexPath, "text/html; charset=utf-8"))
		mux.HandleFunc("GET /app.js", serveStaticFile(filepath.Join(webDir, "app.js"), "application/javascript; charset=utf-8"))
		mux.HandleFunc("GET /styles.css", serveStaticFile(filepath.Join(webDir, "styles.css"), "text/css; charset=utf-8"))
	}
	return mux
}
