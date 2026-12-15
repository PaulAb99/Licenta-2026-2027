package security

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
)

func TestSignVerifyDomainAndReplayGuard(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	priv, err := NewPrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("NewPrivateKeyFromSeed failed: %v", err)
	}
	pub := priv.Public().(ed25519.PublicKey)

	if _, err := NewPrivateKeyFromSeed([]byte("too-short")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey on short seed")
	}
	if _, err := SignBase64(ed25519.PrivateKey([]byte("bad")), []byte("msg")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey on invalid private key length")
	}

	msg := []byte(`{"policy_id":"pol_01","seq":1}`)
	sig, err := SignBase64(priv, msg)
	if err != nil {
		t.Fatalf("SignBase64 failed: %v", err)
	}

	if err := VerifyBase64(pub, msg, sig); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if !errors.Is(VerifyBase64(pub, msg, sig+"\n"), ErrSignatureMismatch) {
		t.Fatalf("expected ErrSignatureMismatch when base64 contains newline")
	}
	if !errors.Is(VerifyBase64(pub, []byte("tampered"), sig), ErrSignatureMismatch) {
		t.Fatalf("expected ErrSignatureMismatch on tampered payload")
	}

	env, err := SignEnvelope(priv, contracts.DomainPolicy, msg)
	if err != nil {
		t.Fatalf("SignEnvelope failed: %v", err)
	}
	got, err := VerifyEnvelope(pub, contracts.DomainPolicy, env)
	if err != nil {
		t.Fatalf("VerifyEnvelope failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("VerifyEnvelope payload mismatch: got %q want %q", got, msg)
	}
	if _, err := VerifyEnvelope(pub, contracts.DomainEvent, env); !errors.Is(err, ErrDomainMismatch) {
		t.Fatalf("expected ErrDomainMismatch on wrong expected domain, got %v", err)
	}

	badEnv := env
	badEnv.PayloadB64 = env.PayloadB64 + "\r\n"
	if _, err := VerifyEnvelope(pub, contracts.DomainPolicy, badEnv); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for non-canonical payload_b64, got %v", err)
	}

	statePath := filepath.Join(t.TempDir(), "replay.json")
	guard := NewReplayGuard([]string{"rpi5-lab-01"})
	guard.SetPersistPath(statePath)

	if !errors.Is(guard.Check("", 1), ErrUnknownNode) {
		t.Fatalf("expected ErrUnknownNode for empty node_id")
	}
	if !errors.Is(guard.Check("rogue-node", 1), ErrUnknownNode) {
		t.Fatalf("expected ErrUnknownNode for unregistered node_id")
	}
	if err := guard.Check("rpi5-lab-01", 1); err != nil {
		t.Fatalf("Check(seq=1) should pass before Commit: %v", err)
	}
	if err := guard.Commit("rpi5-lab-01", 1); err != nil {
		t.Fatalf("Commit(seq=1) should pass: %v", err)
	}
	if !errors.Is(guard.Accept("rpi5-lab-01", 1), ErrReplayDetected) {
		t.Fatalf("duplicate seq 1 must fail")
	}

	reloaded := NewReplayGuard([]string{"rpi5-lab-01"})
	if err := reloaded.LoadFromFile(statePath); err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}
	if !errors.Is(reloaded.Accept("rpi5-lab-01", 1), ErrReplayDetected) {
		t.Fatalf("reloaded ReplayGuard must still reject seq=1")
	}
	if err := reloaded.Accept("rpi5-lab-01", 2); err != nil {
		t.Fatalf("reloaded ReplayGuard should accept seq=2: %v", err)
	}

	bSeqPath := filepath.Join(t.TempDir(), "bundle_seq.json")
	bs, err := NewSeqStore(bSeqPath)
	if err != nil {
		t.Fatalf("NewSeqStore: %v", err)
	}
	if p := bs.PeekNext("rpi5-lab-01"); p != 1 {
		t.Fatalf("expected PeekNext 1 before Next, got %d", p)
	}
	if pAgain := bs.PeekNext("rpi5-lab-01"); pAgain != 1 {
		t.Fatalf("expected PeekNext to be idempotent, got %d", pAgain)
	}
	s1, err := bs.Next("rpi5-lab-01")
	if err != nil || s1 != 1 {
		t.Fatalf("expected seq 1, got %d (%v)", s1, err)
	}
	bs2, err := NewSeqStore(bSeqPath)
	if err != nil {
		t.Fatalf("reload SeqStore: %v", err)
	}
	s2, err := bs2.Next("rpi5-lab-01")
	if err != nil || s2 != 2 {
		t.Fatalf("expected persisted seq 2, got %d (%v)", s2, err)
	}
}

func TestLoadPrivateKeyFileAndRollbackOnPersistError(t *testing.T) {
	dir := t.TempDir()
	seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)
	expectedPub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)

	rawPath := filepath.Join(dir, "raw.key")
	hexPath := filepath.Join(dir, "hex.key")
	b64Path := filepath.Join(dir, "b64.key")
	badPath := filepath.Join(dir, "bad.key")

	if err := os.WriteFile(rawPath, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hexPath, []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b64Path, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPath, []byte("not-a-valid-seed"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{rawPath, hexPath, b64Path} {
		pub, _, err := LoadPrivateKeyFile(p)
		if err != nil || !bytes.Equal(pub, expectedPub) {
			t.Fatalf("LoadPrivateKeyFile(%s) failed: err=%v", p, err)
		}
	}
	if _, _, err := LoadPrivateKeyFile(badPath); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for %s, got %v", badPath, err)
	}

	// Point persistPath at an existing directory so os.Rename fails and triggers rollback.
	badDir := filepath.Join(dir, "unwritable_dir_target")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}

	guard := NewReplayGuard([]string{"rpi5-lab-01"})
	guard.SetPersistPath(badDir)
	if err := guard.Commit("rpi5-lab-01", 5); err == nil {
		t.Fatalf("expected Commit to fail when persistPath is a directory")
	}
	guard.SetPersistPath("")
	if err := guard.Check("rpi5-lab-01", 1); err != nil {
		t.Fatalf("expected seq=1 to still be valid after Commit rollback, got %v", err)
	}

	seqStore, err := NewSeqStore("")
	if err != nil {
		t.Fatal(err)
	}
	seqStore.persistPath = badDir
	if _, err := seqStore.Next("rpi5-lab-01"); err == nil {
		t.Fatalf("expected SeqStore.Next to fail when persistPath is a directory")
	}
	if got := seqStore.PeekNext("rpi5-lab-01"); got != 1 {
		t.Fatalf("expected PeekNext=1 after Next rollback, got %d", got)
	}
}

func TestCrossLanguageGoldenSignedEnvelope(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "..", "tests", "fixtures", "signed_event_envelope.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	var golden struct {
		PublicKeyB64 string                   `json:"public_key_b64"`
		Envelope     contracts.SignedEnvelope `json:"envelope"`
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("unmarshal golden fixture: %v", err)
	}

	pubBytes, err := base64.StdEncoding.Strict().DecodeString(golden.PublicKeyB64)
	if err != nil {
		t.Fatalf("decode pubkey: %v", err)
	}
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	expectedPriv := ed25519.NewKeyFromSeed(seed)
	expectedPub := expectedPriv.Public().(ed25519.PublicKey)
	if !bytes.Equal(pubBytes, expectedPub) {
		t.Fatalf("golden pubkey mismatch")
	}

	payload, err := VerifyEnvelope(ed25519.PublicKey(pubBytes), contracts.DomainEvent, golden.Envelope)
	if err != nil {
		t.Fatalf("VerifyEnvelope failed on Rust-signed fixture: %v", err)
	}
	var evt contracts.EdgeEvent
	if err := json.Unmarshal(payload, &evt); err != nil {
		t.Fatalf("unmarshal EdgeEvent: %v", err)
	}
	if err := contracts.ValidateEvent(evt); err != nil {
		t.Fatalf("ValidateEvent failed: %v", err)
	}
	if evt.EventID != "evt_golden_0001" || evt.Detections[0].BBoxNorm != [4]float32{0, 0.25, 1, 0.9} {
		t.Fatalf("unexpected decoded event: %+v", evt)
	}
}
