package telegram

import (
	"fmt"
	"strings"
	"time"

	"github.com/licenta-2026-2027/cloud/internal/contracts"
)

// Authorizer gates Stage 1 prompt compilation strictly to allowlisted Telegram user IDs.
type Authorizer struct {
	allowed map[int64]bool
}

func NewAuthorizer(userIDs []int64) *Authorizer {
	m := make(map[int64]bool, len(userIDs))
	for _, id := range userIDs {
		if id > 0 {
			m[id] = true
		}
	}
	return &Authorizer{allowed: m}
}

func (a *Authorizer) IsAuthorized(telegramUserID int64) bool {
	return telegramUserID > 0 && a.allowed[telegramUserID]
}

// FormatPolicyConfirmation produces the human-readable rule echo shown alongside `[Cancel Rule]`.
func FormatPolicyConfirmation(p contracts.Policy) string {
	ttlMs := p.ExpiresAtMs - p.IssuedAtMs
	if ttlMs < 0 {
		ttlMs = 0
	}
	ttl := (time.Duration(ttlMs) * time.Millisecond).Round(time.Second)

	classes := strings.Join(p.Target.TargetClasses, ", ")
	if classes == "" {
		classes = "none"
	}

	msg := fmt.Sprintf(
		"Active policy %s (%s) on zone %q [%s]: classes=[%s] action=%s",
		p.PolicyID,
		ttl,
		p.Target.ZoneID,
		p.Target.CameraID,
		classes,
		p.Action.OnMatch,
	)
	if p.Target.Corroboration != nil {
		msg += fmt.Sprintf(" corr=%s/%s(%dms)",
			p.Target.Corroboration.CameraID,
			p.Target.Corroboration.ZoneID,
			p.Target.Corroboration.WindowMs,
		)
	}
	if p.Action.VlmPrompt != nil && *p.Action.VlmPrompt != "" {
		msg += fmt.Sprintf(" vlm_prompt=%q", *p.Action.VlmPrompt)
	}
	return msg
}
