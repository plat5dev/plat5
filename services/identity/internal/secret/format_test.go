package secret

import (
	"strings"
	"testing"
)

func TestPrefixes(t *testing.T) {
	if got := UserKeyPrefix("plat5"); got != "plat5-uk-1-" {
		t.Fatalf("user key prefix %q", got)
	}
	if got := MemberKeyPrefix("plat5"); got != "plat5-mk-1-" {
		t.Fatalf("member key prefix %q", got)
	}
	if got := ServiceAccountKeyPrefix("plat5"); got != "plat5-sa-1-" {
		t.Fatalf("service account key prefix %q", got)
	}
	if got := InvitePrefix("acme"); got != "acme-i-1-" {
		t.Fatalf("invite prefix %q", got)
	}
}

func TestParseGenerated(t *testing.T) {
	for _, prefix := range []string{UserKeyPrefix("plat5"), MemberKeyPrefix("plat5"), ServiceAccountKeyPrefix("plat5"), InvitePrefix("plat5")} {
		s, err := Generate(prefix)
		if err != nil {
			t.Fatal(err)
		}
		if !Parse(prefix, s) {
			t.Fatalf("Parse(%q, %q) = false", prefix, s)
		}
	}
}

func TestParseRejects(t *testing.T) {
	secret := strings.Repeat("A", 43)
	for _, s := range []string{
		"",
		"plat5-uk-1-",
		"plat5-uk-1-" + secret[:42],
		"plat5-uk-1-" + secret + "A",
		"plat5-uk-1-" + secret[:42] + "=",
		"acme-uk-1-" + secret,
		"plat5-mk-1-" + secret,
		"plat5-i-1-" + secret,
		"plat5-k-2-" + secret,
		"plat5uk1" + secret,
	} {
		if Parse(UserKeyPrefix("plat5"), s) {
			t.Fatalf("Parse(user key, %q) should fail", s)
		}
	}
	for _, s := range []string{
		"",
		"plat5-mk-1-",
		"plat5-mk-1-" + secret[:42],
		"plat5-mk-1-" + secret + "A",
		"acme-mk-1-" + secret,
		"plat5-uk-1-" + secret,
		"plat5-i-1-" + secret,
		"plat5-k-2-" + secret,
	} {
		if Parse(MemberKeyPrefix("plat5"), s) {
			t.Fatalf("Parse(member key, %q) should fail", s)
		}
	}
	for _, s := range []string{
		"plat5-uk-1-" + secret,
		"plat5-mk-1-" + secret,
		"acme-i-1-" + secret,
		"plat5-i-1-" + secret[:42],
	} {
		if Parse(InvitePrefix("plat5"), s) {
			t.Fatalf("Parse(invite, %q) should fail", s)
		}
	}
}
