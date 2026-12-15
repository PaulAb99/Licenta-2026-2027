package security

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
)

var (
	ErrSignatureMismatch = errors.New("ed25519 signature verification failed")
	ErrDomainMismatch    = errors.New("signed envelope domain mismatch")
	ErrReplayDetected    = errors.New("replay or non-monotonic sequence rejected")
	ErrUnknownNode       = errors.New("unregistered or empty edge node_id")
	ErrInvalidKey        = errors.New("invalid ed25519 key material")
	ErrInvalidEnvelope   = errors.New("invalid signed envelope")
)

// KeyFromSeedString deterministically derives an Ed25519 keypair from an arbitrary passphrase/seed.
func KeyFromSeedString(seed string) (ed25519.PublicKey, ed25519.PrivateKey) {
	sum := sha256.Sum256([]byte(seed))
	priv := ed25519.NewKeyFromSeed(sum[:])
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv
}

// NewPrivateKeyFromSeed validates seed length before deriving an Ed25519 private key.
func NewPrivateKeyFromSeed(seed []byte) (ed25519.PrivateKey, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: seed must be %d bytes, got %d", ErrInvalidKey, ed25519.SeedSize, len(seed))
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadPrivateKeyFile loads a 32-byte Ed25519 seed from raw binary, 64-char hex, or base64.
func LoadPrivateKeyFile(path string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var seed []byte
	if len(raw) == ed25519.SeedSize {
		seed = raw
	} else {
		text := strings.TrimSpace(string(raw))
		if len(text) == 64 {
			decoded, hexErr := hex.DecodeString(text)
			if hexErr == nil && len(decoded) == ed25519.SeedSize {
				seed = decoded
			}
		}
		if seed == nil {
			decoded, b64Err := base64.StdEncoding.Strict().DecodeString(text)
			if b64Err != nil || len(decoded) != ed25519.SeedSize {
				return nil, nil, fmt.Errorf("%w: %s", ErrInvalidKey, path)
			}
			seed = decoded
		}
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv, nil
}

func SignBase64(priv ed25519.PrivateKey, payload []byte) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("%w: private key must be %d bytes, got %d", ErrInvalidKey, ed25519.PrivateKeySize, len(priv))
	}
	sig := ed25519.Sign(priv, payload)
	return base64.StdEncoding.EncodeToString(sig), nil
}

func decodeStrictBase64(s string) ([]byte, error) {
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("non-canonical base64 input")
	}
	return base64.StdEncoding.Strict().DecodeString(s)
}

func VerifyBase64(pub ed25519.PublicKey, payload []byte, sigB64 string) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: public key must be %d bytes", ErrInvalidKey, ed25519.PublicKeySize)
	}
	sig, err := decodeStrictBase64(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrSignatureMismatch
	}
	if !ed25519.Verify(pub, payload, sig) {
		return ErrSignatureMismatch
	}
	return nil
}

func domainMessage(domain string, payload []byte) []byte {
	msg := make([]byte, 0, len(domain)+1+len(payload))
	msg = append(msg, domain...)
	msg = append(msg, '\n')
	msg = append(msg, payload...)
	return msg
}

func SignEnvelope(priv ed25519.PrivateKey, domain string, payload []byte) (contracts.SignedEnvelope, error) {
	sig, err := SignBase64(priv, domainMessage(domain, payload))
	if err != nil {
		return contracts.SignedEnvelope{}, err
	}
	return contracts.SignedEnvelope{
		Domain:           domain,
		PayloadB64:       base64.StdEncoding.EncodeToString(payload),
		SignatureEd25519: sig,
	}, nil
}

func VerifyEnvelope(pub ed25519.PublicKey, expectedDomain string, env contracts.SignedEnvelope) ([]byte, error) {
	if env.Domain != expectedDomain {
		return nil, fmt.Errorf("%w: expected %q got %q", ErrDomainMismatch, expectedDomain, env.Domain)
	}
	payload, err := decodeStrictBase64(env.PayloadB64)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if err := VerifyBase64(pub, domainMessage(expectedDomain, payload), env.SignatureEd25519); err != nil {
		return nil, err
	}
	return payload, nil
}

func writeAtomicJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	cleanup := func(cause error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return cause
	}
	if _, err := f.Write(data); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ReplayGuard tracks per-node monotonic sequence numbers for registered Edge nodes.
type ReplayGuard struct {
	mu          sync.Mutex
	allowed     map[string]bool
	lastSeq     map[string]uint64
	persistPath string
}

func NewReplayGuard(allowedNodes []string) *ReplayGuard {
	allowed := make(map[string]bool, len(allowedNodes))
	for _, id := range allowedNodes {
		if strings.TrimSpace(id) != "" {
			allowed[id] = true
		}
	}
	return &ReplayGuard{
		allowed: allowed,
		lastSeq: make(map[string]uint64, len(allowed)),
	}
}

func (g *ReplayGuard) SetPersistPath(path string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.persistPath = strings.TrimSpace(path)
}

func (g *ReplayGuard) checkLocked(nodeID string, seq uint64) error {
	if strings.TrimSpace(nodeID) == "" || !g.allowed[nodeID] {
		return fmt.Errorf("%w: %q", ErrUnknownNode, nodeID)
	}
	if seq == 0 {
		return fmt.Errorf("%w: node=%s seq must be >= 1", ErrReplayDetected, nodeID)
	}
	last := g.lastSeq[nodeID]
	if seq <= last {
		return fmt.Errorf("%w: node=%s got=%d last=%d", ErrReplayDetected, nodeID, seq, last)
	}
	return nil
}

// Check verifies whether (nodeID, seq) is valid and strictly newer without mutating state.
func (g *ReplayGuard) Check(nodeID string, seq uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.checkLocked(nodeID, seq)
}

// Commit advances the recorded sequence watermark for nodeID if (nodeID, seq) is strictly newer.
func (g *ReplayGuard) Commit(nodeID string, seq uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkLocked(nodeID, seq); err != nil {
		return err
	}
	prev, existed := g.lastSeq[nodeID]
	g.lastSeq[nodeID] = seq
	if g.persistPath != "" {
		if err := writeAtomicJSON(g.persistPath, g.lastSeq); err != nil {
			if existed {
				g.lastSeq[nodeID] = prev
			} else {
				delete(g.lastSeq, nodeID)
			}
			return err
		}
	}
	return nil
}

// Accept checks and commits (nodeID, seq) atomically.
func (g *ReplayGuard) Accept(nodeID string, seq uint64) error {
	return g.Commit(nodeID, seq)
}

// SaveToFile atomically persists per-node sequence watermarks to JSON.
func (g *ReplayGuard) SaveToFile(path string) error {
	g.mu.Lock()
	snapshot := make(map[string]uint64, len(g.lastSeq))
	for k, v := range g.lastSeq {
		snapshot[k] = v
	}
	g.mu.Unlock()
	return writeAtomicJSON(path, snapshot)
}

// LoadFromFile restores previously saved sequence watermarks for allowed nodes.
func (g *ReplayGuard) LoadFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var snapshot map[string]uint64
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for nodeID, seq := range snapshot {
		if g.allowed[nodeID] && seq > g.lastSeq[nodeID] {
			g.lastSeq[nodeID] = seq
		}
	}
	return nil
}

// SeqStore allocates and persists strictly monotonic per-node sequence numbers (bundles and policies).
type SeqStore struct {
	mu          sync.Mutex
	lastSeq     map[string]uint64
	persistPath string
}

func NewSeqStore(persistPath string) (*SeqStore, error) {
	s := &SeqStore{
		lastSeq:     make(map[string]uint64),
		persistPath: strings.TrimSpace(persistPath),
	}
	if s.persistPath != "" {
		if err := s.LoadFromFile(s.persistPath); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *SeqStore) LoadFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var snapshot map[string]uint64
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range snapshot {
		if v > s.lastSeq[k] {
			s.lastSeq[k] = v
		}
	}
	return nil
}

func (s *SeqStore) PeekNext(nodeID string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSeq[nodeID] + 1
}

func (s *SeqStore) Next(nodeID string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, existed := s.lastSeq[nodeID]
	next := prev + 1
	s.lastSeq[nodeID] = next
	if s.persistPath != "" {
		if err := writeAtomicJSON(s.persistPath, s.lastSeq); err != nil {
			if existed {
				s.lastSeq[nodeID] = prev
			} else {
				delete(s.lastSeq, nodeID)
			}
			return 0, err
		}
	}
	return next, nil
}
