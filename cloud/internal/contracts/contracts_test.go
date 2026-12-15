package contracts

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestCocoClassesAndLookup(t *testing.T) {
	seen := make(map[string]bool, len(CocoClasses))
	for _, cls := range CocoClasses {
		if cls == "" {
			t.Fatalf("empty COCO class entry")
		}
		if seen[cls] {
			t.Fatalf("duplicate COCO class %q", cls)
		}
		seen[cls] = true
	}
	if len(seen) != 80 {
		t.Fatalf("expected 80 COCO classes, got %d", len(seen))
	}

	if !IsValidCocoClass("person") || !IsValidCocoClass("Person") || !IsValidCocoClass("CELL PHONE") {
		t.Fatalf("expected valid COCO class lookups to succeed")
	}
	for _, invalid := range []string{"", " ", " person", "drone", "alien"} {
		if IsValidCocoClass(invalid) {
			t.Fatalf("expected %q to fail IsValidCocoClass", invalid)
		}
	}
}

func TestCanonicalJSONBytesPreservesHTMLChars(t *testing.T) {
	raw, err := CanonicalJSONBytes(map[string]string{"expr": "a<b && c>d"})
	if err != nil {
		t.Fatalf("CanonicalJSONBytes: %v", err)
	}
	if !bytes.Contains(raw, []byte("a<b && c>d")) {
		t.Fatalf("expected unescaped HTML characters, got %s", raw)
	}
}

func TestValidateEventAndFreshness(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "fixtures", "valid_event.json"))
	if err != nil {
		t.Fatalf("read valid_event.json: %v", err)
	}
	var valid EdgeEvent
	if err := json.Unmarshal(raw, &valid); err != nil {
		t.Fatalf("unmarshal valid_event.json: %v", err)
	}
	if err := ValidateEvent(valid); err != nil {
		t.Fatalf("expected valid_event.json to pass ValidateEvent: %v", err)
	}

	nilDets := valid
	nilDets.Detections = nil
	if ValidateEvent(nilDets) == nil {
		t.Fatalf("expected nil Detections to fail ValidateEvent")
	}

	badHash := "not-sha256"
	badArt := valid
	badArt.Artifacts.RoiSha256 = &badHash
	if ValidateEvent(badArt) == nil {
		t.Fatalf("expected malformed roi_sha256 to fail")
	}

	badBox := valid
	badBox.Detections = []Detection{{Class: "person", Confidence: 0.9, BBoxNorm: [4]float32{0.8, 0.2, 0.2, 0.9}}}
	if ValidateEvent(badBox) == nil {
		t.Fatalf("expected inverted bbox_norm to fail")
	}

	badReason := valid
	badReason.TriggerReason = "UNKNOWN_REASON"
	if ValidateEvent(badReason) == nil {
		t.Fatalf("expected invalid trigger_reason to fail")
	}

	now := int64(1_700_000_000_000)
	fresh := valid
	fresh.TimestampMs = now - 10_000
	if err := ValidateEventFreshness(fresh, now, 300_000, 5_000); err != nil {
		t.Fatalf("expected fresh event to pass: %v", err)
	}
	stale := valid
	stale.TimestampMs = now - 300_001
	if ValidateEventFreshness(stale, now, 300_000, 5_000) == nil {
		t.Fatalf("expected stale event to fail")
	}
	future := valid
	future.TimestampMs = now + 5_001
	if ValidateEventFreshness(future, now, 300_000, 5_000) == nil {
		t.Fatalf("expected future event to fail")
	}
}

func TestValidatePolygonZoneFromFixtureAndEdgeCases(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "fixtures", "valid_config_bundle.json"))
	if err != nil {
		t.Fatalf("read valid_config_bundle.json: %v", err)
	}
	var bundle NodeConfigBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("unmarshal valid_config_bundle.json: %v", err)
	}
	if len(bundle.Zones) == 0 {
		t.Fatalf("expected fixture zones")
	}
	z := bundle.Zones[0]
	if err := ValidatePolygonZone(z); err != nil {
		t.Fatalf("expected fixture zone to validate: %v", err)
	}

	badLevel := z
	badLevel.DefaultAlertLevel = 3
	if ValidatePolygonZone(badLevel) == nil {
		t.Fatalf("expected invalid default_alert_level to fail")
	}

	badDwell := z
	badDwell.MinDwellMs = MaxZoneDwellMs + 1
	if ValidatePolygonZone(badDwell) == nil {
		t.Fatalf("expected excess min_dwell_ms to fail")
	}

	nanVert := z
	nanVert.Vertices = []PolygonVertex{{X: math.NaN(), Y: 0.1}, {X: 0.8, Y: 0.1}, {X: 0.8, Y: 0.9}}
	if ValidatePolygonZone(nanVert) == nil {
		t.Fatalf("expected NaN vertex to fail")
	}

	collinear := z
	collinear.Vertices = []PolygonVertex{{X: 0.1, Y: 0.1}, {X: 0.5, Y: 0.5}, {X: 0.9, Y: 0.9}}
	if ValidatePolygonZone(collinear) == nil {
		t.Fatalf("expected zero-area collinear polygon to fail")
	}
}
