package plat5http

import (
	"net/http"
	"sort"
	"strings"
)

const (
	HeaderMemberID   = "X-Plat5-Member-Id"
	HeaderUserID     = "X-Plat5-User-Id"
	HeaderOperatorID = "X-Plat5-Operator-Id"
)

// Context holds the Plat5 request headers and verified signature metadata
// forwarded to a service by a Plat5 front door.
type Context struct {
	RequestID  string
	MemberID   string
	UserID     string
	OperatorID string

	// Nodes maps snake_case kind names (e.g. "organization", "project",
	// "cost_center") to node IDs extracted from X-Plat5-<Kind>-Id headers.
	Nodes map[string]string

	// Verified carries X-Plat5-Signature v2 metadata when Middleware verified the
	// request, or nil otherwise.
	Verified *Verified
}

// Node returns the resolved node ID for kind, or "" if not present.
func (c Context) Node(kind string) string {
	return c.Nodes[kind]
}

// KindHeaderName formats a snake_case kind slug into its X-Plat5-<Kind>-Id
// header name (e.g. "project" -> "X-Plat5-Project-Id",
// "cost_center" -> "X-Plat5-Cost-Center-Id").
func KindHeaderName(kind string) string {
	parts := strings.Split(kind, "_")
	for i, part := range parts {
		if len(part) == 0 {
			continue
		}
		b := part[0]
		if b >= 'a' && b <= 'z' {
			parts[i] = string(b-'a'+'A') + part[1:]
		}
	}
	return "X-Plat5-" + strings.Join(parts, "-") + "-Id"
}

// FromRequest extracts Plat5 context headers and any *Verified metadata from r.
// When r was verified on a non-operator plane (e.g. customer gateway),
// OperatorID is cleared so customer requests can never spoof operator identity.
func FromRequest(r *http.Request) Context {
	if r == nil {
		return Context{Nodes: map[string]string{}}
	}
	ctx := FromHeaders(r.Header)
	ctx.Verified = VerifiedFromContext(r.Context())
	if ctx.Verified != nil && ctx.Verified.Plane != PlaneOperator {
		ctx.OperatorID = ""
	}
	return ctx
}

// FromHeaders extracts Plat5 context headers from h (without Verified metadata).
// Header names are sorted before case-insensitive iteration so non-canonical
// header map keys work and duplicate-case selection is deterministic.
func FromHeaders(h http.Header) Context {
	ctx := Context{
		Nodes: map[string]string{},
	}
	if len(h) == 0 {
		return ctx
	}
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		low := strings.ToLower(name)
		vals := h[name]
		switch low {
		case "x-request-id":
			if ctx.RequestID == "" {
				ctx.RequestID = firstNonEmptyTrimmed(vals)
			}
			continue
		case "x-plat5-member-id":
			if ctx.MemberID == "" {
				ctx.MemberID = firstNonEmptyTrimmed(vals)
			}
			continue
		case "x-plat5-user-id":
			if ctx.UserID == "" {
				ctx.UserID = firstNonEmptyTrimmed(vals)
			}
			continue
		case "x-plat5-operator-id":
			if ctx.OperatorID == "" {
				ctx.OperatorID = firstNonEmptyTrimmed(vals)
			}
			continue
		}

		kind, ok := parseNodeKindHeader(low)
		if !ok || ctx.Nodes[kind] != "" {
			continue
		}
		if val := firstNonEmptyTrimmed(vals); val != "" {
			ctx.Nodes[kind] = val
		}
	}
	return ctx
}

func firstNonEmptyTrimmed(vals []string) string {
	for _, raw := range vals {
		if val := strings.TrimSpace(raw); val != "" {
			return val
		}
	}
	return ""
}

func parseNodeKindHeader(lowerName string) (string, bool) {
	const prefix = "x-plat5-"
	const suffix = "-id"
	if !strings.HasPrefix(lowerName, prefix) || !strings.HasSuffix(lowerName, suffix) {
		return "", false
	}
	if len(lowerName) <= len(prefix)+len(suffix) {
		return "", false
	}
	middle := lowerName[len(prefix) : len(lowerName)-len(suffix)]
	if isReservedPlat5Segment(middle) {
		return "", false
	}
	return strings.ReplaceAll(middle, "-", "_"), true
}

func isReservedPlat5Segment(middle string) bool {
	switch middle {
	case "member", "user", "operator", "signature", "audit", "credential":
		return true
	}
	if strings.HasPrefix(middle, "audit-") ||
		strings.HasPrefix(middle, "credential-") ||
		strings.HasPrefix(middle, "allowed-") ||
		strings.HasPrefix(middle, "signature-") {
		return true
	}
	return false
}
