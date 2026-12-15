package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
	"github.com/licenta-2026-2027/cloud/internal/policy"
	"github.com/licenta-2026-2027/cloud/internal/security"
	"github.com/licenta-2026-2027/cloud/internal/storage"
)

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func resolveWebDir(flagVal string) (string, error) {
	candidates := []string{"./web", "../web", "../../web"}
	if strings.TrimSpace(flagVal) != "" {
		candidates = []string{flagVal}
	}
	for _, dir := range candidates {
		abs, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		indexPath := filepath.Join(abs, "index.html")
		info, err := os.Stat(indexPath)
		if err == nil && !info.IsDir() {
			return abs, nil
		}
	}
	return "", fmt.Errorf("could not locate web assets (tried %v)", candidates)
}

func parseNodeKeys(raw string) (map[string]ed25519.PublicKey, []string, error) {
	keys := make(map[string]ed25519.PublicKey)
	var nodeIDs []string
	if strings.TrimSpace(raw) == "" {
		return keys, nodeIDs, nil
	}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		nodeID, pubB64, ok := strings.Cut(entry, "=")
		nodeID = strings.TrimSpace(nodeID)
		pubB64 = strings.TrimSpace(pubB64)
		if !ok || nodeID == "" || pubB64 == "" {
			return nil, nil, fmt.Errorf("invalid -node-keys entry %q (expected node_id=base64_pubkey)", entry)
		}
		pubBytes, err := base64.StdEncoding.Strict().DecodeString(pubB64)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			return nil, nil, fmt.Errorf("invalid ed25519 public key for node %q", nodeID)
		}
		if _, exists := keys[nodeID]; !exists {
			nodeIDs = append(nodeIDs, nodeID)
		}
		keys[nodeID] = ed25519.PublicKey(pubBytes)
	}
	return keys, nodeIDs, nil
}

func main() {
	addr := flag.String("addr", envOrDefault("CLOUD_HTTP_ADDR", "127.0.0.1:8080"), "HTTP control-plane listen address")
	webDirFlag := flag.String("web-dir", "", "Path to lightweight SPA assets (defaults to ./web or ../web)")
	nodeKeysFlag := flag.String("node-keys", os.Getenv("CLOUD_NODE_KEYS"), "Comma-separated Edge node public keys (node_id=base64_ed25519_pub)")
	virtualNodesCount := flag.Int("virtual-nodes-count", 0, "Register virtual-rpi5-0001..N for loadsim")
	virtualNodesKey := flag.String("virtual-nodes-key", "", "Base64 Ed25519 public key shared by virtual loadsim nodes")
	cloudSigningKey := flag.String("cloud-signing-key", os.Getenv("CLOUD_SIGNING_KEY_PATH"), "Path to Cloud Ed25519 32-byte seed file")
	cloudSigningSeed := flag.String("cloud-signing-seed", "licenta-cloud-dev-seed", "Fallback dev seed when -cloud-signing-key is unset")
	stateDir := flag.String("state-dir", os.Getenv("CLOUD_STATE_DIR"), "Optional directory persisting ReplayGuard and SeqStore watermarks")
	apiToken := flag.String("api-token", os.Getenv("CLOUD_API_TOKEN"), "Optional Bearer token required on admin/node sync endpoints")
	maxEventAgeSec := flag.Int64("max-event-age-sec", 300, "Maximum accepted past event timestamp age in seconds (0 disables)")
	devAllowUnsigned := flag.Bool("dev-allow-unsigned", false, "Allow unsigned events for local development only (NEVER use in production)")
	flag.Parse()

	resolvedWebDir, err := resolveWebDir(*webDirFlag)
	if err != nil {
		log.Fatalf("startup check failed: %v", err)
	}

	nodeKeys, registeredNodes, err := parseNodeKeys(*nodeKeysFlag)
	if err != nil {
		log.Fatalf("invalid -node-keys: %v", err)
	}

	if *virtualNodesCount > 0 {
		var vPub ed25519.PublicKey
		if strings.TrimSpace(*virtualNodesKey) != "" {
			rawPub, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(*virtualNodesKey))
			if err != nil || len(rawPub) != ed25519.PublicKeySize {
				log.Fatalf("invalid -virtual-nodes-key")
			}
			vPub = ed25519.PublicKey(rawPub)
		} else if !*devAllowUnsigned {
			log.Fatalf("-virtual-nodes-count > 0 requires -virtual-nodes-key (or -dev-allow-unsigned)")
		}
		for i := 1; i <= *virtualNodesCount; i++ {
			id := fmt.Sprintf("virtual-rpi5-%04d", i)
			registeredNodes = append(registeredNodes, id)
			if vPub != nil {
				nodeKeys[id] = vPub
			}
		}
	}

	if len(nodeKeys) == 0 && !*devAllowUnsigned {
		log.Printf("WARNING: no -node-keys configured and -dev-allow-unsigned=false; POST /api/events will reject all events")
	}
	if *devAllowUnsigned {
		log.Printf("WARNING: -dev-allow-unsigned enabled; unregistered nodes bypass Ed25519 signature checks")
		registeredNodes = append(registeredNodes, "rpi5-lab-01")
	}
	if *apiToken == "" {
		log.Printf("WARNING: -api-token is unset; read/policy/zone endpoints are open (bind to loopback/WireGuard only)")
	}

	var cloudPub ed25519.PublicKey
	var cloudPriv ed25519.PrivateKey
	if strings.TrimSpace(*cloudSigningKey) != "" {
		cloudPub, cloudPriv, err = security.LoadPrivateKeyFile(strings.TrimSpace(*cloudSigningKey))
		if err != nil {
			log.Fatalf("failed to load -cloud-signing-key %s: %v", *cloudSigningKey, err)
		}
	} else {
		cloudPub, cloudPriv = security.KeyFromSeedString(*cloudSigningSeed)
	}
	log.Printf("Cloud Control Plane Ed25519 public key: %s", base64.StdEncoding.EncodeToString(cloudPub))

	var replayStatePath, bundleSeqPath, policySeqPath string
	if strings.TrimSpace(*stateDir) != "" {
		replayStatePath = filepath.Join(strings.TrimSpace(*stateDir), "replay_seq.json")
		bundleSeqPath = filepath.Join(strings.TrimSpace(*stateDir), "bundle_seq.json")
		policySeqPath = filepath.Join(strings.TrimSpace(*stateDir), "policy_seq.json")
	}

	replayGuard := security.NewReplayGuard(registeredNodes)
	if replayStatePath != "" {
		if err := replayGuard.LoadFromFile(replayStatePath); err != nil {
			log.Fatalf("failed to load replay state %s: %v", replayStatePath, err)
		}
		replayGuard.SetPersistPath(replayStatePath)
	}

	bundleSeqs, err := security.NewSeqStore(bundleSeqPath)
	if err != nil {
		log.Fatalf("failed to initialize bundle sequence store: %v", err)
	}
	policySeqs, err := security.NewSeqStore(policySeqPath)
	if err != nil {
		log.Fatalf("failed to initialize policy sequence store: %v", err)
	}

	topo := policy.NewTopologyWhitelist()
	topo.RegisterZone("rpi5-lab-01", "cam_01", "left_door")
	store := storage.NewInMemoryStore()
	_ = store.SaveZone("rpi5-lab-01", contracts.PolygonZone{
		ZoneID:            "left_door",
		CameraID:          "cam_01",
		DefaultAlertLevel: 1,
		MinDwellMs:        0,
		Vertices: []contracts.PolygonVertex{
			{X: 0.2, Y: 0.15},
			{X: 0.8, Y: 0.15},
			{X: 0.8, Y: 0.95},
			{X: 0.2, Y: 0.95},
		},
	})

	cp := &controlPlane{
		store:            store,
		replayGuard:      replayGuard,
		bundleSeqs:       bundleSeqs,
		nodeKeys:         nodeKeys,
		devAllowUnsigned: *devAllowUnsigned,
		maxEventAgeMs:    *maxEventAgeSec * 1000,
		maxFutureSkewMs:  5_000,
		apiToken:         *apiToken,
		cloudPriv:        cloudPriv,
		topo:             topo,
		policySeqs:       policySeqs,
	}
	if _, err := cp.rebuildAndSaveBundle("rpi5-lab-01"); err != nil {
		log.Fatalf("failed to build initial node config bundle: %v", err)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           cp.buildMux(resolvedWebDir),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("Cloud Control Plane listening on %s (serving UI from %s)", *addr, resolvedWebDir)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("ListenAndServe: %v", err)
		}
	}()

	<-ctx.Done()
	log.Printf("Shutting down Cloud Control Plane...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		log.Printf("HTTP shutdown error: %v", err)
	}
	if replayStatePath != "" {
		if err := replayGuard.SaveToFile(replayStatePath); err != nil {
			log.Printf("failed to persist replay state: %v", err)
		}
	}
}
