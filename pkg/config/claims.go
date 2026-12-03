package config

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var serviceNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// IsValidServiceName reports whether name matches the canonical Plat5 service
// name grammar (`^[a-z][a-z0-9-]{0,63}$`).
func IsValidServiceName(name string) bool {
	return serviceNameRE.MatchString(name)
}

// JoinFieldErrors formats a slice of FieldErrors as a semicolon-separated string.
func JoinFieldErrors(errs []FieldError) string {
	parts := make([]string, len(errs))
	for i, e := range errs {
		parts[i] = e.Error()
	}
	return strings.Join(parts, "; ")
}

// MaxDurationSecs caps durations at 100 years so Go time.Duration never overflows.
const MaxDurationSecs = uint64(36_500) * 86_400

// ParseDurationSecs parses a positive Plat5 duration string (`10s`, `5m`, `24h`, `30d`)
// into seconds. Returns (0, false) on invalid syntax, zero, overflow, or > 36500d.
func ParseDurationSecs(raw string) (uint64, bool) {
	if len(raw) < 2 {
		return 0, false
	}
	unit := raw[len(raw)-1]
	numPart := raw[:len(raw)-1]
	var mult uint64
	switch unit {
	case 's':
		mult = 1
	case 'm':
		mult = 60
	case 'h':
		mult = 3600
	case 'd':
		mult = 86_400
	default:
		return 0, false
	}
	n, err := strconv.ParseUint(numPart, 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	if n > math.MaxUint64/mult {
		return 0, false
	}
	secs := n * mult
	if secs > MaxDurationSecs {
		return 0, false
	}
	return secs, true
}

// ClaimAt looks up a JWT claim using exact top-level key matching FIRST,
// falling back to dot-separated object traversal only when no exact top-level
// key matches. This supports both nested claims (`org.sso`, `user.id`) and
// URI/namespaced claims (`https://app.example/roles`, `cognito:groups`).
func ClaimAt(claims map[string]any, key string) (any, bool) {
	if claims == nil || key == "" {
		return nil, false
	}
	if v, ok := claims[key]; ok {
		return v, true
	}
	if !strings.ContainsRune(key, '.') {
		return nil, false
	}
	var cur any = claims
	for _, seg := range strings.Split(key, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[seg]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

// GlobMatch performs full-string anchored `*` globbing (each `*` matches 0+ runes).
func GlobMatch(pattern, value string) bool {
	if !strings.ContainsRune(pattern, '*') {
		return pattern == value
	}
	p := []rune(pattern)
	v := []rune(value)
	pi, vi := 0, 0
	starPI, starVI := -1, 0
	for vi < len(v) {
		if pi < len(p) && p[pi] == '*' {
			starPI = pi
			pi++
			starVI = vi
		} else if pi < len(p) && p[pi] == v[vi] {
			pi++
			vi++
		} else if starPI >= 0 {
			pi = starPI + 1
			starVI++
			vi = starVI
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// ClaimValueMatches reports whether actual satisfies any glob pattern in patterns.
// For `scope` and `scp` string claims, whitespace-delimited tokens are also checked.
func ClaimValueMatches(key string, actual any, patterns []string) bool {
	matchAny := func(s string) bool {
		for _, pat := range patterns {
			if GlobMatch(pat, s) {
				return true
			}
		}
		return false
	}
	switch v := actual.(type) {
	case string:
		if matchAny(v) {
			return true
		}
		if key == "scope" || key == "scp" {
			for _, tok := range strings.Fields(v) {
				if matchAny(tok) {
					return true
				}
			}
		}
		return false
	case []any:
		for _, item := range v {
			if s, ok := scalarClaimString(item); ok && matchAny(s) {
				return true
			}
		}
		return false
	case []string:
		for _, item := range v {
			if matchAny(item) {
				return true
			}
		}
		return false
	default:
		if s, ok := scalarClaimString(actual); ok {
			return matchAny(s)
		}
		return false
	}
}

func scalarClaimString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case bool:
		return strconv.FormatBool(t), true
	case int:
		return strconv.Itoa(t), true
	case int64:
		return strconv.FormatInt(t, 10), true
	case uint64:
		return strconv.FormatUint(t, 10), true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case fmt.Stringer:
		return t.String(), true
	default:
		return "", false
	}
}

func sortStrings(s []string) {
	sort.Strings(s)
}
