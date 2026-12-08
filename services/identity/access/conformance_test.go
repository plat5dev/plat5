package access

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/plat5/identity/feed"
)

type authzenConformanceFixture struct {
	AuthSchemes []struct {
		Name                  string  `json:"name"`
		AuthScheme            string  `json:"auth_scheme"`
		Token                 string  `json:"token"`
		ExpectedAuthorization *string `json:"expected_authorization"`
	} `json:"auth_schemes"`
	WireEvaluations []struct {
		Name         string          `json:"name"`
		Subject      AuthzenSubject  `json:"subject"`
		Action       AuthzenAction   `json:"action"`
		Resource     AuthzenResource `json:"resource"`
		Context      map[string]any  `json:"context"`
		ExpectedJSON json.RawMessage `json:"expected_json"`
	} `json:"wire_evaluations"`
	NodeBuilderParity struct {
		MemberID               string          `json:"member_id"`
		MemberType             string          `json:"member_type"`
		RootID                 string          `json:"root_id"`
		RolesProperty          string          `json:"roles_property"`
		Roles                  []string        `json:"roles"`
		Action                 string          `json:"action"`
		ResourceKind           string          `json:"resource_kind"`
		ResourceID             string          `json:"resource_id"`
		Chain                  []ChainNode     `json:"chain"`
		ExpectedSubject        json.RawMessage `json:"expected_subject"`
		ExpectedResource       json.RawMessage `json:"expected_resource"`
		ExpectedIdentityAction json.RawMessage `json:"expected_identity_action"`
	} `json:"node_builder_parity"`
}

func decodeCanonicalJSON(t *testing.T, raw []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("unmarshal JSON %s: %v", string(raw), err)
	}
	return v
}

func TestConformanceAuthZENPayloads(t *testing.T) {
	path := filepath.Join("..", "..", "..", "testdata", "conformance", "authzen_payloads.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var fx authzenConformanceFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	t.Run("auth_schemes", func(t *testing.T) {
		for _, tc := range fx.AuthSchemes {
			t.Run(tc.Name, func(t *testing.T) {
				var seenAuth string
				var hasAuth bool
				var seenPath string
				pdp := &HTTPPDP{
					client: &http.Client{
						Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
							seenPath = r.URL.Path
							vals := r.Header.Values("Authorization")
							hasAuth = len(vals) > 0
							if hasAuth {
								seenAuth = vals[0]
							}
							rec := httptest.NewRecorder()
							rec.WriteHeader(http.StatusOK)
							_, _ = rec.WriteString(`{"decision":true}`)
							return rec.Result(), nil
						}),
					},
				}
				authz := feed.Authorizer{
					URL:        "http://pdp.internal:8383",
					Timeout:    time.Second,
					Token:      tc.Token,
					AuthScheme: tc.AuthScheme,
				}
				decisions, err := pdp.EvaluateBatch(context.Background(), authz, []AuthzenRequest{{
					Subject:  AuthzenSubject{Type: "member", ID: "01m_1"},
					Action:   AuthzenAction{Name: "project:read"},
					Resource: AuthzenResource{Type: "project", ID: "01p_1"},
				}})
				if err != nil || len(decisions) != 1 || !decisions[0] {
					t.Fatalf("EvaluateBatch = (%v, %v)", decisions, err)
				}
				if seenPath != "/access/v1/evaluation" {
					t.Fatalf("path = %q, want /access/v1/evaluation", seenPath)
				}
				if tc.ExpectedAuthorization == nil {
					if hasAuth {
						t.Fatalf("expected no Authorization header, got %q", seenAuth)
					}
				} else if !hasAuth || seenAuth != *tc.ExpectedAuthorization {
					t.Fatalf("Authorization = %q (present=%v), want %q", seenAuth, hasAuth, *tc.ExpectedAuthorization)
				}
			})
		}
	})

	t.Run("wire_evaluations", func(t *testing.T) {
		for _, tc := range fx.WireEvaluations {
			t.Run(tc.Name, func(t *testing.T) {
				var seenBody []byte
				var seenContentType string
				pdp := &HTTPPDP{
					client: &http.Client{
						Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
							seenContentType = r.Header.Get("Content-Type")
							var readErr error
							seenBody, readErr = io.ReadAll(r.Body)
							if readErr != nil {
								t.Errorf("read request body: %v", readErr)
							}
							rec := httptest.NewRecorder()
							rec.WriteHeader(http.StatusOK)
							_, _ = rec.WriteString(`{"decision":true}`)
							return rec.Result(), nil
						}),
					},
				}
				req := AuthzenRequest{
					Subject:  tc.Subject,
					Action:   tc.Action,
					Resource: tc.Resource,
					Context:  tc.Context,
				}
				decisions, err := pdp.EvaluateBatch(context.Background(), feed.Authorizer{
					URL:     "http://pdp.internal:8383",
					Timeout: time.Second,
				}, []AuthzenRequest{req})
				if err != nil || len(decisions) != 1 || !decisions[0] {
					t.Fatalf("EvaluateBatch = (%v, %v)", decisions, err)
				}
				if !strings.HasPrefix(seenContentType, "application/json") {
					t.Fatalf("Content-Type = %q, want application/json", seenContentType)
				}
				got := decodeCanonicalJSON(t, seenBody)
				want := decodeCanonicalJSON(t, tc.ExpectedJSON)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("wire JSON mismatch:\ngot:  %s\nwant: %s", string(seenBody), string(tc.ExpectedJSON))
				}
			})
		}
	})

	t.Run("node_builder_parity", func(t *testing.T) {
		nb := fx.NodeBuilderParity
		req := BuildNodeAuthzenRequest(nb.MemberID, nb.RootID, nb.Action, nb.ResourceKind, nb.ResourceID, nb.Chain)
		req = WithSubjectContext(req, nb.MemberType, nb.RolesProperty, nb.Roles)

		rawSubj, err := json.Marshal(req.Subject)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(decodeCanonicalJSON(t, rawSubj), decodeCanonicalJSON(t, nb.ExpectedSubject)) {
			t.Fatalf("subject mismatch:\ngot:  %s\nwant: %s", string(rawSubj), string(nb.ExpectedSubject))
		}

		rawRes, err := json.Marshal(req.Resource)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(decodeCanonicalJSON(t, rawRes), decodeCanonicalJSON(t, nb.ExpectedResource)) {
			t.Fatalf("resource mismatch:\ngot:  %s\nwant: %s", string(rawRes), string(nb.ExpectedResource))
		}

		rawAct, err := json.Marshal(req.Action)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(decodeCanonicalJSON(t, rawAct), decodeCanonicalJSON(t, nb.ExpectedIdentityAction)) {
			t.Fatalf("action mismatch:\ngot:  %s\nwant: %s", string(rawAct), string(nb.ExpectedIdentityAction))
		}
	})
}
