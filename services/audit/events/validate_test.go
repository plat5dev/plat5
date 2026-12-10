package events

import (
	stderrors "errors"
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/plat5/internal/svc/apierr"
)

func testIntentJSON(at time.Time) string {
	return `{
		"occurred_at": "` + at.UTC().Format(time.RFC3339Nano) + `",
		"nodes": [{"kind": "organization", "id": "01j9zx4k7m2p5q8r1s3t6v9w0y"}, {"kind": "project", "id": "01j9zx5a"}],
		"actor": {"member_id": "01j9zx5b8c1d4e7f0g3h6j9k2m", "user_id": null, "auth_type": "member_key", "key_id": "01j9zx5c"},
		"service": "identity",
		"method": "PATCH",
		"route": "/orgs/{organization}/projects/{project}/bindings/{binding_id}",
		"params": {"binding_id": "01j9zx6n2p5q8r1s4t7v0w3x6y"},
		"ip": "203.0.113.7",
		"user_agent": "curl/8.7.1"
	}`
}

func userIntentJSON(at time.Time) string {
	return `{
		"occurred_at": "` + at.UTC().Format(time.RFC3339Nano) + `",
		"nodes": [],
		"actor": {"member_id": null, "user_id": "01j9zx7u", "auth_type": "jwt", "key_id": null},
		"service": "identity",
		"method": "POST",
		"route": "/orgs",
		"params": {},
		"ip": "203.0.113.7",
		"user_agent": null
	}`
}

var (
	validIntent = testIntentJSON(time.Date(2026, 10, 8, 18, 30, 0, 123_456_000, time.UTC))
	userIntent  = userIntentJSON(time.Date(2026, 10, 8, 18, 30, 0, 0, time.UTC))
)

func fieldPaths(t *testing.T, err error) []string {
	t.Helper()
	var apiErr *apierr.APIError
	if !stderrors.As(err, &apiErr) || apiErr.Status != 422 {
		t.Fatalf("want 422, got %v", err)
	}
	var paths []string
	for _, f := range apiErr.Details.(map[string]any)["fields"].([]apierr.Field) {
		if strings.TrimSpace(f.Message) == "" || strings.Contains(f.Message, "That doesn't look right") {
			t.Fatalf("non-actionable message on field %q: %q", f.Path, f.Message)
		}
		paths = append(paths, f.Path)
	}
	return paths
}

func TestParseIntent(t *testing.T) {
	in, final, err := ParseIntent("7d6f1c2e-4b0a-4e8e-9a51-3f2b8c1d9e04", []byte(validIntent))
	if err != nil || final != nil {
		t.Fatal(err, final)
	}
	if in.Source != SourceGateway || in.RequestID == nil || *in.RequestID != "7d6f1c2e-4b0a-4e8e-9a51-3f2b8c1d9e04" {
		t.Fatalf("gateway metadata: %+v", in)
	}
	if !in.OccurredAt.Equal(time.Date(2026, 10, 8, 18, 30, 0, 123_000_000, time.UTC)) {
		t.Fatalf("occurred_at is kept to the millisecond: %v", in.OccurredAt)
	}
	if *in.RootID != "01j9zx4k7m2p5q8r1s3t6v9w0y" || in.Nodes[1].Kind != "project" || in.Actor.Type != ActorMember || *in.Actor.MemberID == "" ||
		in.Actor.UserID != nil || *in.Actor.KeyID != "01j9zx5c" || in.Params["binding_id"] == "" || *in.UserAgent != "curl/8.7.1" {
		t.Fatalf("parsed: %+v", in)
	}

	in, _, err = ParseIntent("r", []byte(userIntent))
	if err != nil || in.RootID != nil || len(in.Nodes) != 0 || in.Actor.Type != ActorUser || in.Actor.MemberID != nil || *in.Actor.UserID != "01j9zx7u" ||
		in.Actor.KeyID != nil || in.UserAgent != nil {
		t.Fatalf("a user route's intent: %+v %v", in, err)
	}
}

func TestParseServiceEvent(t *testing.T) {
	body := `{
		"idempotency_key": "outbox-01ja2z6q",
		"occurred_at": "2026-10-08T18:30:00.123456Z",
		"service": "billing",
		"action": "invoice.finalized",
		"nodes": [{"kind": "organization", "id": "01o"}],
		"actor": {"type": "system", "ref": "billing-worker"},
		"details": {"amount_cents": 4200},
		"created_id": "01inv"
	}`
	in, out, err := ParseServiceEvent([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if in.Source != SourceService || in.RequestID != nil || *in.IdempotencyKey != "outbox-01ja2z6q" ||
		*in.Action != "invoice.finalized" || in.Service != "billing" || *in.RootID != "01o" ||
		in.Actor.Type != ActorSystem || *in.Actor.Ref != "billing-worker" {
		t.Fatalf("parsed service event: %+v", in)
	}
	if out.Outcome != OutcomeRecorded || out.Status != nil || *out.CreatedID != "01inv" || string(out.Details) != `{"amount_cents": 4200}` {
		t.Fatalf("parsed service outcome: %+v", out)
	}

	for name, tc := range map[string]struct{ body, field string }{
		"missing idempotency_key": {`{"occurred_at":"2026-10-08T18:30:00Z","service":"billing","action":"a","actor":{"type":"system"}}`, "idempotency_key"},
		"missing action":          {`{"idempotency_key":"k1","occurred_at":"2026-10-08T18:30:00Z","service":"billing","actor":{"type":"system"}}`, "action"},
		"bad actor type":          {`{"idempotency_key":"k1","occurred_at":"2026-10-08T18:30:00Z","service":"billing","action":"a","actor":{"type":"bot"}}`, "actor.type"},
		"pending outcome":         {`{"idempotency_key":"k1","occurred_at":"2026-10-08T18:30:00Z","service":"billing","action":"a","actor":{"type":"system"},"outcome":"pending"}`, "outcome"},
		"invalid outcome":         {`{"idempotency_key":"k1","occurred_at":"2026-10-08T18:30:00Z","service":"billing","action":"a","actor":{"type":"system"},"outcome":"responded"}`, "outcome"},
		"empty request_id":        {`{"idempotency_key":"k1","occurred_at":"2026-10-08T18:30:00Z","service":"billing","action":"a","actor":{"type":"support"},"request_id":""}`, "request_id"},
		"nul in request_id":       {`{"idempotency_key":"k1","occurred_at":"2026-10-08T18:30:00Z","service":"billing","action":"a","actor":{"type":"support"},"request_id":"req\u00001"}`, "request_id"},
		"nul in details":          {`{"idempotency_key":"k1","occurred_at":"2026-10-08T18:30:00Z","service":"billing","action":"a","actor":{"type":"system"},"details":{"k":"\u0000"}}`, "details"},
		"non-object details":      {`{"idempotency_key":"k1","occurred_at":"2026-10-08T18:30:00Z","service":"billing","action":"a","actor":{"type":"system"},"details":[1]}`, "details"},
		"empty node id":           {`{"idempotency_key":"k1","occurred_at":"2026-10-08T18:30:00Z","service":"billing","action":"a","actor":{"type":"system"},"nodes":[{"kind":"org","id":""}]}`, "nodes[0].id"},
		"empty node kind":         {`{"idempotency_key":"k1","occurred_at":"2026-10-08T18:30:00Z","service":"billing","action":"a","actor":{"type":"system"},"nodes":[{"kind":"","id":"01o"}]}`, "nodes[0].kind"},
		"colon in actor.user_id":  {`{"idempotency_key":"k1","occurred_at":"2026-10-08T18:30:00Z","service":"billing","action":"a","actor":{"type":"user","user_id":"node:01org"}}`, "actor.user_id"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := ParseServiceEvent([]byte(tc.body))
			paths := fieldPaths(t, err)
			if len(paths) != 1 || paths[0] != tc.field {
				t.Fatalf("want %s, got %v", tc.field, paths)
			}
		})
	}
}

func TestParseIntentAcceptsWhatItCanStore(t *testing.T) {
	pastWithinWindow := time.Now().UTC().AddDate(-5, 0, 0).Format(time.RFC3339)
	for name, tc := range map[string]struct{ from, to string }{
		"unknown fields":           {`"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "region": "eu", "actor_v2": {"x": 1},`},
		"within 10y window":        {`2026-10-08T18:30:00.123456Z`, pastWithinWindow},
		"service account key":      {`"auth_type": "member_key"`, `"auth_type": "service_account_key"`},
		"service account jwt":      {`"auth_type": "member_key"`, `"auth_type": "jwt"`},
		"user key":                 {`"auth_type": "member_key"`, `"auth_type": "user_key"`},
		"a new auth_type":          {`"member_key"`, `"mtls"`},
		"member and user":          {`"user_id": null`, `"user_id": "01u"`},
		"any method":               {`"PATCH"`, `"PROPFIND"`},
		"param with slash":         {`"01j9zx6n2p5q8r1s4t7v0w3x6y"`, `"a/b"`},
		"long user agent":          {`"curl/8.7.1"`, `"` + strings.Repeat("a", 2000) + `"`},
		"no actor":                 {`"actor": {"member_id": "01j9zx5b8c1d4e7f0g3h6j9k2m", "user_id": null, "auth_type": "member_key", "key_id": "01j9zx5c"},`, ``},
		"no params, no user agent": {`"params": {"binding_id": "01j9zx6n2p5q8r1s4t7v0w3x6y"},`, ``},
	} {
		t.Run(name, func(t *testing.T) {
			in, _, err := ParseIntent("r", []byte(strings.Replace(validIntent, tc.from, tc.to, 1)))
			if err != nil {
				t.Fatal(err)
			}
			if in.Params == nil || in.Nodes == nil {
				t.Fatalf("params and nodes are never null: %+v", in)
			}
		})
	}
}

func TestParseIntentRefusesWhatItCantStore(t *testing.T) {
	tooOld := time.Now().UTC().AddDate(-11, 0, 0).Format(time.RFC3339)
	tooFuture := time.Now().UTC().AddDate(2, 0, 0).Format(time.RFC3339)
	cases := map[string]struct {
		requestID string
		from, to  string
		field     string
	}{
		"no request id":            {"", "", "", "request_id"},
		"no occurred_at":           {"r", `"occurred_at": "2026-10-08T18:30:00.123456Z",`, ``, "occurred_at"},
		"not a time":               {"r", `2026-10-08T18:30:00.123456Z`, `yesterday`, "occurred_at"},
		"pre-1970 occurred_at":     {"r", `2026-10-08T18:30:00.123456Z`, `1969-12-31T23:59:59.999Z`, "occurred_at"},
		"too old occurred_at":      {"r", `2026-10-08T18:30:00.123456Z`, tooOld, "occurred_at"},
		"too future occurred_at":   {"r", `2026-10-08T18:30:00.123456Z`, tooFuture, "occurred_at"},
		"empty node id":            {"r", `"id": "01j9zx5a"`, `"id": ""`, "nodes[1].id"},
		"colon in node id":         {"r", `"id": "01j9zx5a"`, `"id": "user:victim"`, "nodes[1].id"},
		"empty node kind":          {"r", `"kind": "project"`, `"kind": ""`, "nodes[1].kind"},
		"no service":               {"r", `"service": "identity",`, ``, "service"},
		"empty outcome":            {"r", `"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "outcome": "",`, "outcome"},
		"unknown outcome":          {"r", `"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "outcome": "timed_out",`, "outcome"},
		"status below 100":         {"r", `"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "outcome": "rejected", "status": 99,`, "status"},
		"status above 599":         {"r", `"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "outcome": "rejected", "status": 600,`, "status"},
		"status zero":              {"r", `"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "outcome": "rejected", "status": 0,`, "status"},
		"status overflow":          {"r", `"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "outcome": "rejected", "status": 9999999999,`, "status"},
		"status negative overflow": {"r", `"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "outcome": "rejected", "status": -9999999999,`, "status"},
		"nul in request_id":        {"req\x001", "", "", "request_id"},
		"nul in service":           {"r", `"service": "identity"`, `"service": "iden\u0000tity"`, "service"},
		"nul in action":            {"r", `"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "action": "a\u0000b",`, "action"},
		"nul in method":            {"r", `"PATCH"`, `"PA\u0000TCH"`, "method"},
		"nul in route":             {"r", `"/orgs/{organization}/projects/{project}/bindings/{binding_id}"`, `"/orgs/\u0000"`, "route"},
		"nul in ip":                {"r", `"203.0.113.7"`, `"203.0.\u0000.7"`, "ip"},
		"nul in user_agent":        {"r", `"curl/8.7.1"`, `"curl/\u00008.7.1"`, "user_agent"},
		"nul in actor.member_id":   {"r", `"01j9zx5b8c1d4e7f0g3h6j9k2m"`, `"01\u0000m"`, "actor.member_id"},
		"colon in actor.user_id":   {"r", `"user_id": null`, `"user_id": "node:01org"`, "actor.user_id"},
		"nul in actor.key_id":      {"r", `"01j9zx5c"`, `"01\u0000k"`, "actor.key_id"},
		"nul in params value":      {"r", `"01j9zx6n2p5q8r1s4t7v0w3x6y"`, `"a\u0000b"`, "params"},
		"nul in params key":        {"r", `"binding_id"`, `"bad\u0000key"`, "params"},
		"wrong type":               {"r", `"203.0.113.7"`, `7`, "ip"},
		"nodes a string":           {"r", `"nodes": [`, `"nodes": "x", "nodes2": [`, "nodes"},
		"not json":                 {"r", `{`, `[`, "body"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			body := validIntent
			if tc.from != "" {
				body = strings.Replace(body, tc.from, tc.to, 1)
			}
			_, _, err := ParseIntent(tc.requestID, []byte(body))
			paths := fieldPaths(t, err)
			if len(paths) != 1 || paths[0] != tc.field {
				t.Fatalf("want %s, got %v", tc.field, paths)
			}
		})
	}
}

func TestParseRejectedIntent(t *testing.T) {
	body := strings.Replace(validIntent, `"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "outcome": "rejected", "status": 403,`, 1)
	in, final, err := ParseIntent("r", []byte(body))
	if err != nil || in == nil || final == nil || final.Outcome != OutcomeRejected || *final.Status != 403 {
		t.Fatalf("rejected: %+v %+v %v", in, final, err)
	}
	pending := strings.Replace(validIntent, `"ip": "203.0.113.7",`, `"ip": "203.0.113.7", "outcome": "pending",`, 1)
	if _, final, err := ParseIntent("r", []byte(pending)); err != nil || final != nil {
		t.Fatalf("a pending intent is an intent: %+v %v", final, err)
	}
}

func TestParseOutcome(t *testing.T) {
	ok := map[string]string{
		"responded with details":  `{"outcome":"responded","status":200,"details":{"role":{"from":"developer","to":"admin"}}}`,
		"responded null details":  `{"outcome":"responded","status":204,"details":null}`,
		"rejected":                `{"outcome":"rejected","status":503,"details":null}`,
		"no response, 502":        `{"outcome":"no_response","status":502,"details":null}`,
		"no response, gone":       `{"outcome":"no_response","status":null,"details":null}`,
		"details on rejected":     `{"outcome":"rejected","status":403,"details":{"a":1}}`,
		"created on rejected":     `{"outcome":"rejected","status":403,"created_id":"x"}`,
		"no status on responded":  `{"outcome":"responded"}`,
		"recorded outcome":        `{"outcome":"recorded"}`,
		"status min 100":          `{"outcome":"responded","status":100}`,
		"status max 599":          `{"outcome":"responded","status":599}`,
		"escaped backslash u0000": `{"outcome":"responded","status":200,"details":{"msg":"\\u0000"}}`,
		"unknown fields":          `{"outcome":"responded","status":200,"latency_ms":12}`,
		"with occurred_at":        `{"occurred_at":"2026-10-08T18:30:00.123456Z","outcome":"responded","status":200}`,
		"null occurred_at":        `{"occurred_at":null,"outcome":"responded","status":200}`,
		"big details":             `{"outcome":"responded","status":200,"details":{"a":"` + strings.Repeat("x", 9000) + `"}}`,
	}
	for name, body := range ok {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseOutcome("r", []byte(body)); err != nil {
				t.Fatal(err)
			}
		})
	}

	bad := map[string]struct{ body, field string }{
		"pending":                  {`{"outcome":"pending","status":200}`, "outcome"},
		"unknown outcome":          {`{"outcome":"timed_out","status":504}`, "outcome"},
		"empty outcome":            {`{"outcome":"","status":200}`, "outcome"},
		"no outcome":               {`{"status":200}`, "outcome"},
		"status a string":          {`{"outcome":"responded","status":"200"}`, "status"},
		"status 0":                 {`{"outcome":"responded","status":0}`, "status"},
		"status 99":                {`{"outcome":"responded","status":99}`, "status"},
		"status 600":               {`{"outcome":"responded","status":600}`, "status"},
		"status overflow":          {`{"outcome":"responded","status":9999999999}`, "status"},
		"status negative overflow": {`{"outcome":"responded","status":-9999999999}`, "status"},
		"details not object":       {`{"outcome":"responded","status":200,"details":[1]}`, "details"},
		"details json u0000 val":   {`{"outcome":"responded","status":200,"details":{"a":"x\u0000y"}}`, "details"},
		"details json u0000 key":   {`{"outcome":"responded","status":200,"details":{"\u0000k":1}}`, "details"},
		"details nested u0000":     {`{"outcome":"responded","status":200,"details":{"arr":[{"deep":"\u0000"}]}}`, "details"},
		"details invalid utf8":     {"{\"outcome\":\"responded\",\"status\":200,\"details\":{\"a\":\"\xff\"}}", "details"},
		"nul in created_id":        {`{"outcome":"responded","status":201,"created_id":"01\u0000x"}`, "created_id"},
		"nul in named_member_id":   {`{"outcome":"responded","status":201,"named_member_id":"01\u0000m"}`, "named_member_id"},
		"named not a list":         {`{"outcome":"responded","status":201,"named_node_ids":"01o"}`, "named_node_ids"},
		"colon in named node":      {`{"outcome":"responded","status":201,"named_node_ids":["user:victim"]}`, "named_node_ids[0]"},
		"bad occurred_at":          {`{"occurred_at":"yesterday","outcome":"responded","status":200}`, "occurred_at"},
		"pre-1970 occurred_at":     {`{"occurred_at":"1969-12-31T23:59:59.999Z","outcome":"responded","status":200}`, "occurred_at"},
	}
	for name, tc := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := ParseOutcome("r", []byte(tc.body))
			paths := fieldPaths(t, err)
			if len(paths) != 1 || paths[0] != tc.field {
				t.Fatalf("want %s, got %v", tc.field, paths)
			}
		})
	}
	// NUL byte in ParseOutcome requestID path parameter is also rejected with 422.
	if _, err := ParseOutcome("req\x00bad", []byte(`{"outcome":"responded","status":200}`)); fieldPaths(t, err)[0] != "request_id" {
		t.Fatalf("expected request_id 422 for NUL byte")
	}
}

func TestParseOutcomeIDs(t *testing.T) {
	out, err := ParseOutcome("r", []byte(`{"outcome":"responded","status":201,"details":null,"created_id":"01o",
		"named_node_ids":["01o","01p"],"named_member_id":"01m"}`))
	if err != nil || *out.CreatedID != "01o" || len(out.NamedNodeIDs) != 2 || out.NamedNodeIDs[1] != "01p" || *out.NamedMemberID != "01m" {
		t.Fatalf("ids: %+v %v", out, err)
	}
	out, err = ParseOutcome("r", []byte(`{"outcome":"responded","status":200,"details":null}`))
	if err != nil || out.NamedNodeIDs == nil || len(out.NamedNodeIDs) != 0 || out.NamedMemberID != nil || out.CreatedID != nil {
		t.Fatalf("none named: %+v %v", out, err)
	}
}

func TestParseIntentCompletedFinalFields(t *testing.T) {
	body := strings.Replace(userIntent, `"user_agent": null`, `"user_agent": null, "outcome": "responded", "status": 201, "details": {"name":"acme"}, "created_id": "01o", "named_node_ids": ["01o"], "named_member_id": "01m"`, 1)
	_, final, err := ParseIntent("req-async-1", []byte(body))
	if err != nil || final == nil {
		t.Fatalf("want completed final outcome, got %+v %v", final, err)
	}
	if final.Outcome != "responded" || *final.Status != 201 || string(final.Details) != `{"name":"acme"}` ||
		*final.CreatedID != "01o" || len(final.NamedNodeIDs) != 1 || final.NamedNodeIDs[0] != "01o" || *final.NamedMemberID != "01m" {
		t.Fatalf("unexpected final outcome: %+v", final)
	}

	badDetails := strings.Replace(userIntent, `"user_agent": null`, `"user_agent": null, "outcome": "responded", "status": 200, "details": [1,2]`, 1)
	if _, _, err := ParseIntent("req-async-bad", []byte(badDetails)); err == nil {
		t.Fatal("expected 422 for non-object details")
	}
}

func TestValidateResource(t *testing.T) {
	// Valid resource on intent, outcome, and service event.
	intentBody := strings.Replace(userIntent, `"user_agent": null`, `"user_agent": null, "resource": "todo:01j9zx7t"`, 1)
	in, _, err := ParseIntent("req-res-1", []byte(intentBody))
	if err != nil || in.Resource == nil || *in.Resource != "todo:01j9zx7t" {
		t.Fatalf("intent resource: %+v %v", in, err)
	}
	out, err := ParseOutcome("req-res-1", []byte(`{"outcome":"responded","status":201,"resource":"project:01p:sub"}`))
	if err != nil || out.NamedResource == nil || *out.NamedResource != "project:01p:sub" {
		t.Fatalf("outcome resource: %+v %v", out, err)
	}
	svcIn, _, err := ParseServiceEvent([]byte(`{
		"idempotency_key": "k-res-1",
		"occurred_at": "2026-10-08T18:30:00Z",
		"service": "api",
		"action": "todo.nudged",
		"actor": {"type": "user", "user_id": "01u"},
		"resource": "todo:01j9zx7t"
	}`))
	if err != nil || svcIn.Resource == nil || *svcIn.Resource != "todo:01j9zx7t" {
		t.Fatalf("service event resource: %+v %v", svcIn, err)
	}

	for name, bad := range map[string]string{
		"empty":        "",
		"no colon":     "todo01",
		"empty type":   ":01t",
		"empty id":     "todo:",
		"slash":        "todo:a/b",
		"space":        "todo:a b",
		"type too big": strings.Repeat("a", 65) + ":1",
		"id too big":   "todo:" + strings.Repeat("a", 257),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseOutcome("r", []byte(`{"outcome":"responded","status":200,"resource":"`+bad+`"}`)); fieldPaths(t, err)[0] != "resource" {
				t.Fatalf("expected resource 422 for %q", bad)
			}
		})
	}
}
