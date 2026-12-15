package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
	"github.com/licenta-2026-2027/cloud/internal/security"
)

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func main() {
	targetURL := flag.String("target", "http://127.0.0.1:8080/api/events", "Cloud event ingestion endpoint")
	nodes := flag.Int("nodes", 50, "Number of virtual Edge nodes to emulate concurrently")
	intervalMs := flag.Int("interval-ms", 1000, "Per-node event interval in milliseconds")
	durationSec := flag.Int("duration-sec", 10, "Benchmark duration in seconds")
	seed := flag.String("seed", "licenta-loadsim-v1", "Deterministic seed deriving the Ed25519 keypair")
	flag.Parse()

	if *nodes <= 0 {
		log.Fatalf("invalid -nodes %d: must be > 0", *nodes)
	}
	if *intervalMs <= 0 {
		log.Fatalf("invalid -interval-ms %d: must be > 0", *intervalMs)
	}
	if *durationSec <= 0 {
		log.Fatalf("invalid -duration-sec %d: must be > 0", *durationSec)
	}

	pub, priv := security.KeyFromSeedString(*seed)
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	roiHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	zoneID := "left_door"

	log.Printf("Starting virtual load simulator: nodes=%d interval=%dms duration=%ds pubkey=%s -> %s",
		*nodes, *intervalMs, *durationSec, pubB64, *targetURL)
	log.Printf("Server flags for verified Ed25519 runs: -virtual-nodes-count=%d -virtual-nodes-key=%s",
		*nodes, pubB64)

	transport := &http.Transport{
		MaxIdleConns:        *nodes * 2,
		MaxIdleConnsPerHost: *nodes,
		IdleConnTimeout:     30 * time.Second,
	}
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: transport,
	}

	startedAt := time.Now()
	ctx, cancel := context.WithDeadline(context.Background(), startedAt.Add(time.Duration(*durationSec)*time.Second))
	defer cancel()

	var accepted atomic.Uint64
	var failed atomic.Uint64

	statusMu := sync.Mutex{}
	statusCounts := make(map[int]uint64)
	allLatencies := make([]time.Duration, 0, (*nodes)*(*durationSec*1000 / *intervalMs + 1))

	var wg sync.WaitGroup
	for n := 0; n < *nodes; n++ {
		wg.Add(1)
		nodeID := fmt.Sprintf("virtual-rpi5-%04d", n+1)
		jitter := time.Duration(rand.IntN(*intervalMs)) * time.Millisecond

		go func(id string, initialJitter time.Duration) {
			defer wg.Done()

			if initialJitter > 0 {
				timer := time.NewTimer(initialJitter)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}

			var seq uint64
			ticker := time.NewTicker(time.Duration(*intervalMs) * time.Millisecond)
			defer ticker.Stop()

			localLatencies := make([]time.Duration, 0, 32)
			localStatuses := make(map[int]uint64)

			sendOne := func() {
				seq++
				evt := contracts.EdgeEvent{
					SchemaVersion: contracts.SchemaVersionV2,
					EventID:       fmt.Sprintf("evt_%s_%d", id, seq),
					NodeID:        id,
					Seq:           seq,
					TimestampMs:   time.Now().UnixMilli(),
					CameraID:      "cam_01",
					ZoneID:        &zoneID,
					AlertLevel:    1,
					TriggerReason: contracts.TriggerDefaultZoneWarning,
					Detections: []contracts.Detection{
						{Class: "person", Confidence: 0.89, BBoxNorm: [4]float32{0.35, 0.2, 0.65, 0.9}},
					},
					Artifacts: contracts.EventArtifacts{
						RoiSha256: &roiHash,
					},
				}

				raw, err := contracts.CanonicalJSONBytes(evt)
				if err != nil {
					failed.Add(1)
					return
				}
				env, err := security.SignEnvelope(priv, contracts.DomainEvent, raw)
				if err != nil {
					failed.Add(1)
					return
				}
				body, err := contracts.CanonicalJSONBytes(env)
				if err != nil {
					failed.Add(1)
					return
				}

				req, err := http.NewRequestWithContext(ctx, http.MethodPost, *targetURL, bytes.NewReader(body))
				if err != nil {
					failed.Add(1)
					return
				}
				req.Header.Set("Content-Type", "application/json")

				start := time.Now()
				resp, err := client.Do(req)
				elapsed := time.Since(start)
				if err != nil {
					failed.Add(1)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()

				localLatencies = append(localLatencies, elapsed)
				localStatuses[resp.StatusCode]++
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					accepted.Add(1)
				} else {
					failed.Add(1)
				}
			}

			sendOne()
			for {
				select {
				case <-ctx.Done():
					statusMu.Lock()
					allLatencies = append(allLatencies, localLatencies...)
					for code, count := range localStatuses {
						statusCounts[code] += count
					}
					statusMu.Unlock()
					return
				case <-ticker.C:
					sendOne()
				}
			}
		}(nodeID, jitter)
	}

	wg.Wait()
	elapsedSec := time.Since(startedAt).Seconds()
	slices.Sort(allLatencies)
	p50 := percentile(allLatencies, 0.50)
	p95 := percentile(allLatencies, 0.95)
	p99 := percentile(allLatencies, 0.99)
	throughput := float64(accepted.Load()) / elapsedSec

	log.Printf("Load simulation complete: accepted=%d failed=%d throughput=%.1f events/s statuses=%v p50=%.2fms p95=%.2fms p99=%.2fms",
		accepted.Load(), failed.Load(), throughput, statusCounts,
		float64(p50.Microseconds())/1000.0,
		float64(p95.Microseconds())/1000.0,
		float64(p99.Microseconds())/1000.0)
}
