package storage

import (
	"sync"
	"time"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
)

const DefaultMaxEvents = 10_000

type zoneEntry struct {
	NodeID string
	Zone   contracts.PolygonZone
}

type Repository interface {
	SavePolicy(p contracts.Policy) error
	ListPolicies(nodeID string) []contracts.Policy
	DeletePolicy(policyID string) (nodeID string, deleted bool)
	SaveZone(nodeID string, z contracts.PolygonZone) error
	ListZones(nodeID string) []contracts.PolygonZone
	SaveSignedBundle(nodeID string, env contracts.SignedEnvelope) error
	GetSignedBundle(nodeID string) (contracts.SignedEnvelope, bool)
	SaveCameraSnapshot(nodeID, cameraID string, jpeg []byte) error
	GetCameraSnapshot(nodeID, cameraID string) ([]byte, bool)
	SaveEvent(e contracts.EdgeEvent) error
	ListRecentEvents(limit int) []contracts.EdgeEvent
}

// InMemoryStore provides an O(1) circular-buffer event log, signed bundle cache,
// zone registry, and camera reference snapshot store.
type InMemoryStore struct {
	mu         sync.RWMutex
	policies   []contracts.Policy
	zones      []zoneEntry
	bundles    map[string]contracts.SignedEnvelope
	snapshots  map[string][]byte
	events     []contracts.EdgeEvent
	writeIdx   int
	eventCount int
	maxEvents  int
	nowMs      func() int64
}

func NewInMemoryStore() *InMemoryStore {
	return NewInMemoryStoreWithCapacity(DefaultMaxEvents)
}

func NewInMemoryStoreWithCapacity(maxEvents int) *InMemoryStore {
	if maxEvents <= 0 {
		maxEvents = DefaultMaxEvents
	}
	return &InMemoryStore{
		bundles:   make(map[string]contracts.SignedEnvelope),
		snapshots: make(map[string][]byte),
		events:    make([]contracts.EdgeEvent, maxEvents),
		maxEvents: maxEvents,
		nowMs:     func() int64 { return time.Now().UnixMilli() },
	}
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func clonePolicy(p contracts.Policy) contracts.Policy {
	out := p
	if p.Target.TargetClasses != nil {
		out.Target.TargetClasses = make([]string, len(p.Target.TargetClasses))
		copy(out.Target.TargetClasses, p.Target.TargetClasses)
	}
	if p.Target.Corroboration != nil {
		c := *p.Target.Corroboration
		out.Target.Corroboration = &c
	}
	out.Action.VlmPrompt = cloneStringPtr(p.Action.VlmPrompt)
	out.Action.OnVlmTrue = cloneStringPtr(p.Action.OnVlmTrue)
	out.Action.OnVlmFalse = cloneStringPtr(p.Action.OnVlmFalse)
	out.Action.OnVlmTimeout = cloneStringPtr(p.Action.OnVlmTimeout)
	return out
}

func cloneZone(z contracts.PolygonZone) contracts.PolygonZone {
	out := z
	if z.Vertices != nil {
		out.Vertices = make([]contracts.PolygonVertex, len(z.Vertices))
		copy(out.Vertices, z.Vertices)
	}
	return out
}

func cloneEvent(e contracts.EdgeEvent) contracts.EdgeEvent {
	out := e
	out.ZoneID = cloneStringPtr(e.ZoneID)
	out.PolicyID = cloneStringPtr(e.PolicyID)
	out.Detections = make([]contracts.Detection, len(e.Detections))
	copy(out.Detections, e.Detections)
	out.Artifacts.RoiSha256 = cloneStringPtr(e.Artifacts.RoiSha256)
	out.Artifacts.ClipSha256 = cloneStringPtr(e.Artifacts.ClipSha256)
	return out
}

func (s *InMemoryStore) purgeExpiredPoliciesLocked(now int64) {
	kept := s.policies[:0]
	for _, p := range s.policies {
		if p.ExpiresAtMs > now {
			kept = append(kept, p)
		}
	}
	for i := len(kept); i < len(s.policies); i++ {
		s.policies[i] = contracts.Policy{}
	}
	s.policies = kept
}

func (s *InMemoryStore) SavePolicy(p contracts.Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeExpiredPoliciesLocked(s.nowMs())

	cloned := clonePolicy(p)
	for i, existing := range s.policies {
		if existing.PolicyID == cloned.PolicyID {
			s.policies[i] = cloned
			return nil
		}
	}
	s.policies = append(s.policies, cloned)
	return nil
}

func (s *InMemoryStore) ListPolicies(nodeID string) []contracts.Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeExpiredPoliciesLocked(s.nowMs())

	out := make([]contracts.Policy, 0, len(s.policies))
	for _, p := range s.policies {
		if nodeID == "" || p.NodeID == nodeID {
			out = append(out, clonePolicy(p))
		}
	}
	return out
}

func (s *InMemoryStore) DeletePolicy(policyID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.policies {
		if p.PolicyID == policyID {
			nodeID := p.NodeID
			copy(s.policies[i:], s.policies[i+1:])
			s.policies[len(s.policies)-1] = contracts.Policy{}
			s.policies = s.policies[:len(s.policies)-1]
			return nodeID, true
		}
	}
	return "", false
}

func (s *InMemoryStore) SaveZone(nodeID string, z contracts.PolygonZone) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cloned := cloneZone(z)
	for i, existing := range s.zones {
		if existing.NodeID == nodeID && existing.Zone.CameraID == cloned.CameraID && existing.Zone.ZoneID == cloned.ZoneID {
			s.zones[i].Zone = cloned
			return nil
		}
	}
	s.zones = append(s.zones, zoneEntry{NodeID: nodeID, Zone: cloned})
	return nil
}

func (s *InMemoryStore) ListZones(nodeID string) []contracts.PolygonZone {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]contracts.PolygonZone, 0, len(s.zones))
	for _, entry := range s.zones {
		if nodeID == "" || entry.NodeID == nodeID {
			out = append(out, cloneZone(entry.Zone))
		}
	}
	return out
}

func (s *InMemoryStore) SaveSignedBundle(nodeID string, env contracts.SignedEnvelope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bundles[nodeID] = env
	return nil
}

func (s *InMemoryStore) GetSignedBundle(nodeID string) (contracts.SignedEnvelope, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	env, ok := s.bundles[nodeID]
	return env, ok
}

func snapshotKey(nodeID, cameraID string) string {
	return nodeID + "\x00" + cameraID
}

func (s *InMemoryStore) SaveCameraSnapshot(nodeID, cameraID string, jpeg []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]byte, len(jpeg))
	copy(cp, jpeg)
	s.snapshots[snapshotKey(nodeID, cameraID)] = cp
	return nil
}

func (s *InMemoryStore) GetCameraSnapshot(nodeID, cameraID string) ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw, ok := s.snapshots[snapshotKey(nodeID, cameraID)]
	if !ok {
		return nil, false
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return cp, true
}

// SaveEvent inserts into the circular ring buffer in O(1) time.
func (s *InMemoryStore) SaveEvent(e contracts.EdgeEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events[s.writeIdx] = cloneEvent(e)
	s.writeIdx = (s.writeIdx + 1) % s.maxEvents
	if s.eventCount < s.maxEvents {
		s.eventCount++
	}
	return nil
}

func (s *InMemoryStore) ListRecentEvents(limit int) []contracts.EdgeEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > s.eventCount {
		limit = s.eventCount
	}
	out := make([]contracts.EdgeEvent, limit)
	for i := 0; i < limit; i++ {
		idx := (s.writeIdx - 1 - i + s.maxEvents) % s.maxEvents
		out[i] = cloneEvent(s.events[idx])
	}
	return out
}
