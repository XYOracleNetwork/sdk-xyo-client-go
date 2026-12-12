package payload_test

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

func TestPayloadVersionRadix1000AndSharedVectors(t *testing.T) {
	var doc struct {
		VersionVectors struct {
			Encodings []struct {
				Major  int `json:"major"`
				Minor  int `json:"minor"`
				Patch  int `json:"patch"`
				Packed int `json:"packed"`
			} `json:"encodings"`
			HashSeparation []struct {
				ID               string `json:"id"`
				RawJSON          string `json:"raw_json"`
				EffectiveVersion int    `json:"effective_version"`
				Hash             string `json:"hash"`
				DataHash         string `json:"data_hash"`
			} `json:"hash_separation"`
		} `json:"payload_version_vectors"`
	}
	if err := xyotest.LoadVectorFile("xyo-protocol", "payloads.json", &doc); err != nil {
		t.Fatalf("load payloads.json: %v", err)
	}

	for _, tc := range doc.VersionVectors.Encodings {
		packed, err := payload.EncodePayloadVersion(tc.Major, tc.Minor, tc.Patch)
		if err != nil || packed != tc.Packed {
			t.Fatalf("Encode(%d,%d,%d): got %d err=%v want %d", tc.Major, tc.Minor, tc.Patch, packed, err, tc.Packed)
		}
		dec, err := payload.DecodePayloadVersion(tc.Packed)
		if err != nil || dec.Major != tc.Major || dec.Minor != tc.Minor || dec.Patch != tc.Patch {
			t.Fatalf("Decode(%d): got %+v err=%v", tc.Packed, dec, err)
		}
		if !payload.IsPayloadVersion(tc.Packed) {
			t.Errorf("IsPayloadVersion(%d) expected true", tc.Packed)
		}
	}

	if got := (payload.PayloadVersionComponents{Major: 2, Minor: 1, Patch: 3}).String(); got != "2.1.3" {
		t.Errorf("String(): got %q", got)
	}

	// Verify hash separation & non-mutating GetPayloadVersion against shared JS vectors
	for _, tc := range doc.VersionVectors.HashSeparation {
		t.Run(tc.ID, func(t *testing.T) {
			raw := json.RawMessage(tc.RawJSON)
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			_, hadVerBefore := m["$version"]
			ver, err := payload.GetPayloadVersion(m)
			if err != nil || ver != tc.EffectiveVersion {
				t.Fatalf("GetPayloadVersion: got %d err=%v want %d", ver, err, tc.EffectiveVersion)
			}
			_, hasVerAfter := m["$version"]
			if hadVerBefore != hasVerAfter {
				t.Fatal("GetPayloadVersion must not materialize $version onto payload")
			}

			gotH, err := payload.Hash(raw)
			if err != nil || gotH != tc.Hash {
				t.Errorf("hash: got %s err=%v want %s", gotH, err, tc.Hash)
			}
			gotDH, err := payload.DataHash(raw)
			if err != nil || gotDH != tc.DataHash {
				t.Errorf("dataHash: got %s err=%v want %s", gotDH, err, tc.DataHash)
			}
		})
	}
}

func TestPayloadVersionEdgeCasesAndValidationWiring(t *testing.T) {
	// Valid integer types & json.Number
	validVals := []any{
		0, int8(1), int16(2), int32(3), int64(4),
		uint(5), uint8(6), uint16(7), uint32(8), uint64(9),
		float64(1_000_000), json.Number("2001003"), json.Number("1e6"),
		payload.PayloadVersionMax,
	}
	for _, v := range validVals {
		if !payload.IsPayloadVersion(v) {
			t.Errorf("expected IsPayloadVersion(%T %v) == true", v, v)
		}
	}

	// Invalid types & out-of-range values
	invalidVals := []any{
		-1, payload.PayloadVersionMax + 1,
		uint(payload.PayloadVersionMax + 1),
		uint32(payload.PayloadVersionMax + 1),
		uint64(payload.PayloadVersionMax + 1),
		1.5, math.NaN(), math.Inf(1), float64(-1), float64(payload.PayloadVersionMax + 1),
		json.Number("1.5"), json.Number("bad"), json.Number("1e999"),
		"1000000", true, false, nil,
	}
	for _, v := range invalidVals {
		if payload.IsPayloadVersion(v) {
			t.Errorf("expected IsPayloadVersion(%T %v) == false", v, v)
		}
	}

	// Encode/Decode component errors
	for _, args := range [][3]int{{-1, 0, 0}, {1000, 0, 0}, {0, -1, 0}, {0, 1000, 0}, {0, 0, -1}, {0, 0, 1000}} {
		if _, err := payload.EncodePayloadVersion(args[0], args[1], args[2]); err == nil {
			t.Errorf("expected EncodePayloadVersion(%v) error", args)
		}
	}
	if _, err := payload.DecodePayloadVersion(-1); err == nil {
		t.Fatal("expected DecodePayloadVersion(-1) error")
	}

	// GetPayloadVersion & IsPayloadVersionSupported on nil, typed struct, AnyPayload, invalid $version
	if _, err := payload.GetPayloadVersion(nil); err == nil {
		t.Fatal("expected error on nil payload")
	}
	if v, err := payload.GetPayloadVersion(payload.NewIdPayload("x")); err != nil || v != payload.DefaultPayloadVersion {
		t.Fatalf("typed payload default version: got %d err=%v", v, err)
	}
	if v, err := payload.GetPayloadVersion(payload.NewAnyPayload("network.xyo.test", map[string]any{"$version": 2000000})); err != nil || v != 2000000 {
		t.Fatalf("AnyPayload version: got %d err=%v", v, err)
	}
	if _, err := payload.GetPayloadVersion(map[string]any{"schema": "network.xyo.test", "$version": nil}); err == nil {
		t.Fatal("explicit null $version must fail GetPayloadVersion")
	}

	noVer := map[string]any{"schema": "network.xyo.test"}
	v2 := map[string]any{"schema": "network.xyo.test", "$version": 2_000_000}
	badVer := map[string]any{"schema": "network.xyo.test", "$version": "2.0.0"}

	if ok, err := payload.IsPayloadVersionSupported(noVer); err != nil || !ok {
		t.Fatalf("default version should be supported: ok=%v err=%v", ok, err)
	}
	if ok, err := payload.IsPayloadVersionSupported(v2, 2_000_000); err != nil || !ok {
		t.Fatalf("v2 should be supported: ok=%v err=%v", ok, err)
	}
	if ok, err := payload.IsPayloadVersionSupported(v2, 1_000_000); err != nil || ok {
		t.Fatalf("v2 should not match v1 only: ok=%v err=%v", ok, err)
	}
	if ok, err := payload.IsPayloadVersionSupported(badVer, 1_000_000); err != nil || ok {
		t.Fatalf("malformed $version should return false: ok=%v err=%v", ok, err)
	}
	if _, err := payload.IsPayloadVersionSupported(noVer, -1); err == nil {
		t.Fatal("invalid supported version must return error")
	}
	if _, err := payload.IsPayloadVersionSupported(nil); err == nil {
		t.Fatal("nil payload must return error")
	}

	// ValidatePayload & PayloadWrapper.Validate reject invalid $version
	apBad := payload.NewAnyPayload("network.xyo.test", map[string]any{"$version": -5})
	if errs := payload.ValidatePayload(apBad); len(errs) == 0 {
		t.Fatal("ValidatePayload must reject invalid $version")
	}
	pw, err := payload.Wrap(apBad)
	if err != nil {
		t.Fatal(err)
	}
	if errs := pw.Validate(); len(errs) == 0 {
		t.Fatal("PayloadWrapper.Validate must reject invalid $version")
	}
}
