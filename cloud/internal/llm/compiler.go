package llm

import (
	"context"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
)

type CompileRequest struct {
	UserPrompt     string
	TelegramUserID int64
	NodeID         string
	AvailableZones []string
	AvailableCams  []string
}

// PolicyIntent captures the untrusted LLM-compiled rule intent before the Control Plane
// assigns PolicyID, NodeID, Seq, timestamps, and Ed25519 bundle signature.
type PolicyIntent struct {
	TTLSeconds     int64                  `json:"ttl_seconds"`
	Priority       uint32                 `json:"priority"`
	OverrideTamper bool                   `json:"override_tamper"`
	Target         contracts.PolicyTarget `json:"target"`
	Action         contracts.PolicyAction `json:"action"`
}

type VlmVerifyRequest struct {
	PolicyID  string
	Prompt    string
	RoiJpeg   []byte
	TimeoutMs int
}

type VlmVerifyResult struct {
	Verified  bool   `json:"verified"`
	Reason    string `json:"reason"`
	LatencyMs int64  `json:"latency_ms"`
}

// PolicyCompiler compiles a natural-language user intent into an untrusted PolicyIntent
// (backed by Gemini 2.5 Flash structured outputs with local Ollama fallback).
type PolicyCompiler interface {
	CompilePolicy(ctx context.Context, req CompileRequest) (PolicyIntent, error)
}

// VlmVerifier performs Stage 3 on-demand semantic verification on ~25 KB cropped ROIs.
type VlmVerifier interface {
	VerifyROI(ctx context.Context, req VlmVerifyRequest) (VlmVerifyResult, error)
}
