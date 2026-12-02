package secret

import "strings"

// The kinds of secret identity mints, each with its format's version
// (docs/reference/api/identity.md#secrets).
const (
	userKeyKind              = "uk"
	userKeyVersion           = "1"
	memberKeyKind            = "mk"
	memberKeyVersion         = "1"
	serviceAccountKeyKind    = "sa"
	serviceAccountKeyVersion = "1"
	inviteKind               = "i"
	inviteVersion            = "1"
	secretLen                = 43 // RandomBytes, base64url without padding
)

// UserKeyPrefix is the wire prefix of personal user API keys: {brand}-uk-1-.
func UserKeyPrefix(brand string) string {
	return brand + "-" + userKeyKind + "-" + userKeyVersion + "-"
}

// MemberKeyPrefix is the wire prefix of org-scoped human member API keys:
// {brand}-mk-1-.
func MemberKeyPrefix(brand string) string {
	return brand + "-" + memberKeyKind + "-" + memberKeyVersion + "-"
}

// ServiceAccountKeyPrefix is the wire prefix of service-account API keys:
// {brand}-sa-1-.
func ServiceAccountKeyPrefix(brand string) string {
	return brand + "-" + serviceAccountKeyKind + "-" + serviceAccountKeyVersion + "-"
}

// InvitePrefix is the wire prefix of the invite tokens identity mints:
// {brand}-i-1-.
func InvitePrefix(brand string) string {
	return brand + "-" + inviteKind + "-" + inviteVersion + "-"
}

// Parse reports whether s is a secret with this wire prefix: the prefix and a
// 43-character base64url secret.
func Parse(prefix, s string) bool {
	rest, found := strings.CutPrefix(s, prefix)
	return found && validSecret(rest)
}

func validSecret(s string) bool {
	if len(s) != secretLen {
		return false
	}
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}
