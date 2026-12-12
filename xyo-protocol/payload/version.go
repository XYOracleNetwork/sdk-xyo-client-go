package payload

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	// DefaultPayloadVersion is the effective radix-1000 payload structure version (1.0.0)
	// when the optional "$version" client metadata field is absent.
	DefaultPayloadVersion = 1_000_000

	// PayloadVersionMax is the largest valid packed payload structure version (999.999.999).
	PayloadVersionMax = 999_999_999
)

// PayloadVersionComponents holds the decoded (major, minor, patch) components of a radix-1000 $version.
type PayloadVersionComponents struct {
	Major int
	Minor int
	Patch int
}

// String formats the components as "major.minor.patch".
func (c PayloadVersionComponents) String() string {
	return fmt.Sprintf("%d.%d.%d", c.Major, c.Minor, c.Patch)
}

// IsPayloadVersion reports whether value is a valid packed integer payload version in 0..999_999_999.
// Strings, booleans, fractional numbers, NaN/Inf, and out-of-range values return false.
func IsPayloadVersion(value any) bool {
	_, err := AsPayloadVersion(value)
	return err == nil
}

// AsPayloadVersion validates and converts value into a packed integer payload version in 0..999_999_999.
func AsPayloadVersion(value any) (int, error) {
	switch v := value.(type) {
	case int:
		return checkPayloadVersionInt(int64(v))
	case int8:
		return checkPayloadVersionInt(int64(v))
	case int16:
		return checkPayloadVersionInt(int64(v))
	case int32:
		return checkPayloadVersionInt(int64(v))
	case int64:
		return checkPayloadVersionInt(v)
	case uint:
		if uint64(v) > PayloadVersionMax {
			return 0, fmt.Errorf("invalid payload $version: %d exceeds max %d", v, PayloadVersionMax)
		}
		return int(v), nil
	case uint8:
		return int(v), nil
	case uint16:
		return int(v), nil
	case uint32:
		if uint64(v) > PayloadVersionMax {
			return 0, fmt.Errorf("invalid payload $version: %d exceeds max %d", v, PayloadVersionMax)
		}
		return int(v), nil
	case uint64:
		if v > PayloadVersionMax {
			return 0, fmt.Errorf("invalid payload $version: %d exceeds max %d", v, PayloadVersionMax)
		}
		return int(v), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
			return 0, fmt.Errorf("invalid payload $version: expected integer in 0..%d, got %v", PayloadVersionMax, v)
		}
		if v < 0 || v > PayloadVersionMax {
			return 0, fmt.Errorf("invalid payload $version: %v out of range 0..%d", v, PayloadVersionMax)
		}
		return int(v), nil
	case json.Number:
		s := v.String()
		if strings.ContainsAny(s, ".eE") {
			f, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return 0, fmt.Errorf("invalid payload $version %q: %w", s, err)
			}
			return AsPayloadVersion(f)
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid payload $version %q: %w", s, err)
		}
		return checkPayloadVersionInt(n)
	default:
		return 0, fmt.Errorf("invalid payload $version: expected integer in 0..%d, got %T (%v)", PayloadVersionMax, value, value)
	}
}

func checkPayloadVersionInt(n int64) (int, error) {
	if n < 0 || n > PayloadVersionMax {
		return 0, fmt.Errorf("invalid payload $version: expected integer in 0..%d, got %d", PayloadVersionMax, n)
	}
	return int(n), nil
}

// EncodePayloadVersion packs (major, minor, patch) components (each in 0..999) into
// major*1_000_000 + minor*1_000 + patch.
func EncodePayloadVersion(major, minor, patch int) (int, error) {
	if major < 0 || major > 999 {
		return 0, fmt.Errorf("payload version major must be in 0..999, got %d", major)
	}
	if minor < 0 || minor > 999 {
		return 0, fmt.Errorf("payload version minor must be in 0..999, got %d", minor)
	}
	if patch < 0 || patch > 999 {
		return 0, fmt.Errorf("payload version patch must be in 0..999, got %d", patch)
	}
	return major*1_000_000 + minor*1_000 + patch, nil
}

// DecodePayloadVersion validates and unpacks a radix-1000 packed payload version into components.
func DecodePayloadVersion(version int) (PayloadVersionComponents, error) {
	v, err := AsPayloadVersion(version)
	if err != nil {
		return PayloadVersionComponents{}, err
	}
	return PayloadVersionComponents{
		Major: v / 1_000_000,
		Minor: (v / 1_000) % 1_000,
		Patch: v % 1_000,
	}, nil
}

func extractPayloadVersionField(p any) (present bool, raw any, err error) {
	if p == nil {
		return false, nil, errors.New("payload is nil")
	}
	if m, ok := p.(map[string]any); ok {
		val, exists := m["$version"]
		return exists, val, nil
	}
	if ap, ok := p.(AnyPayload); ok {
		val, exists := ap["$version"]
		return exists, val, nil
	}
	ap, err := ToAnyPayload(p)
	if err != nil {
		return false, nil, err
	}
	val, exists := ap["$version"]
	return exists, val, nil
}

// GetPayloadVersion reads the effective $version of p without mutating p.
// Returns DefaultPayloadVersion (1_000_000) when $version is absent.
// Explicit null or malformed $version values return an error.
func GetPayloadVersion(p any) (int, error) {
	present, raw, err := extractPayloadVersionField(p)
	if err != nil {
		return 0, err
	}
	if !present {
		return DefaultPayloadVersion, nil
	}
	return AsPayloadVersion(raw)
}

// IsPayloadVersionSupported reports whether p's $version is syntactically valid and present in
// supportedVersions. If no supportedVersions are supplied, DefaultPayloadVersion is used.
func IsPayloadVersionSupported(p any, supportedVersions ...int) (bool, error) {
	if len(supportedVersions) == 0 {
		supportedVersions = []int{DefaultPayloadVersion}
	}
	allowed := make(map[int]struct{}, len(supportedVersions))
	for _, sv := range supportedVersions {
		v, err := AsPayloadVersion(sv)
		if err != nil {
			return false, err
		}
		allowed[v] = struct{}{}
	}
	present, raw, err := extractPayloadVersionField(p)
	if err != nil {
		return false, err
	}
	if !present {
		_, ok := allowed[DefaultPayloadVersion]
		return ok, nil
	}
	v, err := AsPayloadVersion(raw)
	if err != nil {
		return false, nil
	}
	_, ok := allowed[v]
	return ok, nil
}
