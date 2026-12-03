package access_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/plat5/identity/access"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/identity/members"
	"github.com/plat5dev/plat5/identity/metrics"
)

func TestAdmitEmailSyncedClearingAndSuspendedPrincipalNonMutation(t *testing.T) {
	e := setup(t)

	// 1. First sign-in with name and verified email.
	r := e.admit(`{"idp":{"issuer":"https://idp.test","subject":"sara","name":"Sara","email":"sara@example.com","email_synced":true},"chain":[]}`)
	e.expect(r, 200, "first sign-in")
	if r.body["valid"] != true {
		t.Fatalf("expected valid: %v", r.body)
	}
	saraID := r.str("user_id")
	u, err := e.members.GetUser(e.ctx, saraID)
	if err != nil || u.Email == nil || *u.Email != "sara@example.com" {
		t.Fatalf("initial email: u=%+v err=%v", u, err)
	}

	// 2. email_synced=false with omitted email preserves existing email.
	r = e.admit(`{"idp":{"issuer":"https://idp.test","subject":"sara","email_synced":false},"chain":[]}`)
	e.expect(r, 200, "unsynced sign-in")
	u, err = e.members.GetUser(e.ctx, saraID)
	if err != nil || u.Email == nil || *u.Email != "sara@example.com" {
		t.Fatalf("unsynced should preserve email: u=%+v err=%v", u, err)
	}

	// 3. email_synced=true with omitted/null email clears principals.email to NULL (P4-4).
	r = e.admit(`{"idp":{"issuer":"https://idp.test","subject":"sara","email_synced":true},"chain":[]}`)
	e.expect(r, 200, "synced clear email")
	u, err = e.members.GetUser(e.ctx, saraID)
	if err != nil || u.Email != nil {
		t.Fatalf("email_synced=true without email must clear stored email; got %+v err=%v", u, err)
	}

	// 4. Re-set email, suspend user, then attempt sign-in with different email & name:
	//    must return valid=false AND NOT mutate principals.
	r = e.admit(`{"idp":{"issuer":"https://idp.test","subject":"sara","email":"sara@example.com","email_synced":true},"chain":[]}`)
	e.expect(r, 200, "restore email")
	if _, _, err := e.members.SetStatus(e.ctx, saraID, members.StatusSuspended); err != nil {
		t.Fatal(err)
	}
	r = e.admit(`{"idp":{"issuer":"https://idp.test","subject":"sara","name":"Hacked","email":"hacked@example.com","email_synced":true},"chain":[]}`)
	e.expect(r, 200, "suspended sign-in")
	if r.body["valid"] != false {
		t.Fatalf("suspended user must not be admitted: %v", r.body)
	}
	u, err = e.members.GetUser(e.ctx, saraID)
	if err != nil || u.Email == nil || *u.Email != "sara@example.com" || u.Name == nil || *u.Name != "Sara" {
		t.Fatalf("suspended principal must NOT be mutated on rejected sign-in; got name=%v email=%v", u.Name, u.Email)
	}
}

func TestAdmitIgnoresUnknownFieldsForRollingUpgrade(t *testing.T) {
	e := setup(t)
	r := e.admit(`{"idp":{"issuer":"https://idp.test","subject":"future","future_claim":123},"chain":[],"future_flag":true}`)
	e.expect(r, 200, "admit tolerates unknown fields (B-1)")
	if r.body["valid"] != true {
		t.Fatalf("expected valid: %v", r.body)
	}
}

func TestHTTPPDPForwardsRequestIDAndUsesExternalMetricLabel(t *testing.T) {
	metrics.Init()
	var gotReqID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotReqID = r.Header.Get("X-Request-ID")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"decision":true}`))
	}))
	defer srv.Close()

	pdp := access.NewHTTPPDP()
	ctx := httpx.WithRequestID(context.Background(), "req-pdp-trace-42")
	decisions, err := pdp.EvaluateBatch(ctx, feed.Authorizer{
		URL:     srv.URL,
		Timeout: 2 * time.Second,
	}, []access.AuthzenRequest{{
		Subject:  access.AuthzenSubject{Type: "member", ID: "01m"},
		Action:   access.AuthzenAction{Name: "project:read"},
		Resource: access.AuthzenResource{Type: "project", ID: "01p"},
	}})
	if err != nil || len(decisions) != 1 || !decisions[0] {
		t.Fatalf("EvaluateBatch: decisions=%v err=%v", decisions, err)
	}
	if gotReqID != "req-pdp-trace-42" {
		t.Fatalf("outbound PDP X-Request-ID = %q, want req-pdp-trace-42", gotReqID)
	}
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), `authorizer_requests_total{authorizer="external",operation="evaluation",result="allow"}`) {
		t.Fatalf("expected authorizer=\"external\" metric label in /metrics output; got:\n%s", rec.Body.String())
	}
}
