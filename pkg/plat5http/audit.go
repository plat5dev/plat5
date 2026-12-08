package plat5http

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"
)

const (
	HeaderAuditDetails = "X-Plat5-Audit-Details"
	HeaderAuditCreated = "X-Plat5-Audit-Created"
	HeaderAuditNodes   = "X-Plat5-Audit-Nodes"
	HeaderAuditMember  = "X-Plat5-Audit-Member"

	// MaxAuditDetailsBytes is the gateway's 4096-byte cap for X-Plat5-Audit-Details.
	MaxAuditDetailsBytes = 4096
	// MaxAuditIDBytes is the gateway's 128-byte cap for X-Plat5-Audit-Created,
	// X-Plat5-Audit-Member, and each node ID in X-Plat5-Audit-Nodes.
	MaxAuditIDBytes = 128
	// MaxAuditNodes is the gateway's cap on named node IDs in X-Plat5-Audit-Nodes.
	MaxAuditNodes = 32
)

var (
	ErrInvalidAuditDetails  = errors.New("audit details must marshal to a single JSON object")
	ErrAuditDetailsTooLarge = errors.New("audit details exceed 4096 bytes")
	ErrInvalidAuditID       = errors.New("audit id must be 1..128 bytes of visible ASCII without '/'")
	ErrInvalidAuditNodes    = errors.New("audit nodes must contain 1..32 valid node ids")
)

// EncodeAuditDetails marshals v as a single visible-ASCII JSON object within
// MaxAuditDetailsBytes (4096). HTML characters (<, >, &) remain readable; control
// characters, 0x7f, and non-ASCII runes are escaped as \uXXXX (using UTF-16
// surrogate pairs for non-BMP code points > U+FFFF).
func EncodeAuditDetails(v any) (string, error) {
	if v == nil {
		return "", ErrInvalidAuditDetails
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", fmt.Errorf("marshal audit details: %w", err)
	}
	raw := bytes.TrimSpace(buf.Bytes())
	if len(raw) < 2 || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return "", ErrInvalidAuditDetails
	}

	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range string(raw) {
		switch {
		case r >= 0x20 && r < utf8.RuneSelf && r != 0x7f:
			b.WriteRune(r)
		case r > 0xFFFF:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xD800+(r>>10), 0xDC00+(r&0x3FF))
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	if b.Len() > MaxAuditDetailsBytes {
		return "", fmt.Errorf("%w: %d bytes", ErrAuditDetailsTooLarge, b.Len())
	}
	return b.String(), nil
}

// SetAuditDetails encodes v and sets X-Plat5-Audit-Details on w. On error, no
// header is written.
func SetAuditDetails(w http.ResponseWriter, v any) error {
	encoded, err := EncodeAuditDetails(v)
	if err != nil {
		return err
	}
	w.Header().Set(HeaderAuditDetails, encoded)
	return nil
}

// ValidateAuditID checks that id is 1..128 bytes of visible ASCII (0x21..0x7e)
// without '/', matching the gateway's single path-segment ID rule.
func ValidateAuditID(id string) error {
	if len(id) == 0 || len(id) > MaxAuditIDBytes {
		return ErrInvalidAuditID
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		if b < 0x21 || b > 0x7e || b == '/' {
			return ErrInvalidAuditID
		}
	}
	return nil
}

// SetAuditCreated validates id and sets X-Plat5-Audit-Created on w.
func SetAuditCreated(w http.ResponseWriter, id string) error {
	if err := ValidateAuditID(id); err != nil {
		return err
	}
	w.Header().Set(HeaderAuditCreated, id)
	return nil
}

// SetAuditNodes validates nodeIDs (1..32 valid IDs without commas) and memberID,
// then sets both X-Plat5-Audit-Nodes and X-Plat5-Audit-Member on w. If validation
// fails, neither header is written.
func SetAuditNodes(w http.ResponseWriter, nodeIDs []string, memberID string) error {
	if len(nodeIDs) == 0 || len(nodeIDs) > MaxAuditNodes {
		return ErrInvalidAuditNodes
	}
	for _, id := range nodeIDs {
		if err := ValidateAuditID(id); err != nil || strings.ContainsRune(id, ',') {
			return ErrInvalidAuditNodes
		}
	}
	if err := ValidateAuditID(memberID); err != nil {
		return err
	}
	w.Header().Set(HeaderAuditNodes, strings.Join(nodeIDs, ","))
	w.Header().Set(HeaderAuditMember, memberID)
	return nil
}
