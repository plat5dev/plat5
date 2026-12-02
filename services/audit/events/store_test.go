package events

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/audit/db"
	"github.com/plat5dev/plat5/audit/internal/id"
	"github.com/plat5dev/plat5/audit/metrics"
)

// newTestStore migrates a fresh schema on AUDIT_TEST_DATABASE_URL, or skips.
// The append-only rules live in SQL, so these run against Postgres.
func newTestStore(t *testing.T) (*Store, *pgxpool.Pool) {
	t.Helper()
	url := os.Getenv("AUDIT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("AUDIT_TEST_DATABASE_URL is unset")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("audit_test_%d", time.Now().UnixNano())
	pool, err := db.ConnectSchema(ctx, url, schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE")
		pool.Close()
	})
	if err := db.MigrateSchema(ctx, pool, schema); err != nil {
		t.Fatal(err)
	}
	s := NewStore(pool)
	if err := s.EnsureAround(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	return s, pool
}

// testIntent is a member key's event on project 01p of org 01o.
func testIntent(requestID string, at time.Time) *Intent {
	return &Intent{
		Source:     SourceGateway,
		RequestID:  strPtr(requestID),
		OccurredAt: at.UTC().Truncate(time.Millisecond),
		RootID:     strPtr("01o"),
		Nodes:      []Node{{Kind: "organization", ID: "01o"}, {Kind: "project", ID: "01p"}},
		Actor: Actor{Type: ActorMember, MemberID: strPtr("01m"), AuthType: strPtr(AuthMemberKey),
			KeyID: strPtr("01k")},
		Service: "identity",
		Method:  strPtr("PATCH"),
		Route:   strPtr("/orgs/{organization}/projects/{project}/bindings/{binding_id}"),
		Params:  map[string]string{"binding_id": "01b2"},
		IP:      strPtr("203.0.113.7"),
	}
}

// userEvent is a person's event on a user route: no root, no nodes.
func userEvent(requestID string, at time.Time) *Intent {
	return &Intent{
		Source:     SourceGateway,
		RequestID:  strPtr(requestID),
		OccurredAt: at.UTC().Truncate(time.Millisecond),
		Nodes:      []Node{},
		Actor:      Actor{Type: ActorUser, UserID: strPtr("01u"), AuthType: strPtr(AuthJWT)},
		Service:    "identity",
		Method:     strPtr("POST"),
		Route:      strPtr("/orgs"),
		Params:     map[string]string{},
		IP:         strPtr("203.0.113.7"),
	}
}

func intPtr(i int) *int { return &i }

func strPtr(s string) *string { return &s }

func ptrTime(t time.Time) *time.Time { return &t }

func requestIDs(list []*Event) []string {
	var got []string
	for _, e := range list {
		if e.RequestID != nil {
			got = append(got, *e.RequestID)
		} else {
			got = append(got, "")
		}
	}
	return got
}

func TestCreateIntentCompletedSingleWrite(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now()

	// User route completed single write (async mode): stores details, created_id,
	// named_node_ids, named_member_id and indexes created + named node logs.
	uOut := &Outcome{
		Outcome:       "responded",
		Status:        intPtr(201),
		Details:       json.RawMessage(`{"name":"acme"}`),
		CreatedID:     strPtr("01org"),
		NamedNodeIDs:  []string{"01org"},
		NamedMemberID: strPtr("01mem"),
	}
	created, err := s.CreateIntent(ctx, userEvent("req-async-user", now), uOut)
	if err != nil || !created {
		t.Fatalf("completed user event: %v %v", created, err)
	}
	nodeList, _, err := s.List(ctx, Filter{Log: "01org", NodeRead: true, Limit: 10})
	if err != nil || len(nodeList) != 1 {
		t.Fatalf("expected event in named/created node log: %v %+v", err, nodeList)
	}
	if e := nodeList[0]; e.Outcome.Outcome != "responded" || *e.Status != 201 || string(e.Details) != `{"name": "acme"}` ||
		*e.CreatedID != "01org" || *e.NamedMemberID != "01mem" {
		t.Fatalf("unexpected stored event: %+v", e)
	}

	// Tree route completed single write: stores details & created_id, ignores named_*.
	tOut := &Outcome{
		Outcome:       "responded",
		Status:        intPtr(201),
		Details:       json.RawMessage(`{"role":"admin"}`),
		CreatedID:     strPtr("01proj2"),
		NamedNodeIDs:  []string{"01ignored"},
		NamedMemberID: strPtr("01ignoredm"),
	}
	created, err = s.CreateIntent(ctx, testIntent("req-async-tree", now), tOut)
	if err != nil || !created {
		t.Fatalf("completed tree event: %v %v", created, err)
	}
	createdList, _, err := s.List(ctx, Filter{Log: "01proj2", NodeRead: true, Limit: 10})
	if err != nil || len(createdList) != 1 || len(createdList[0].NamedNodeIDs) != 0 || createdList[0].NamedMemberID != nil {
		t.Fatalf("tree route created log / ignored named fields: %v %+v", err, createdList)
	}
	ignoredList, _, err := s.List(ctx, Filter{Log: "01ignored", NodeRead: true, Limit: 10})
	if err != nil || len(ignoredList) != 0 {
		t.Fatalf("named_node_ids on tree route must not index: %v %+v", err, ignoredList)
	}
}

func TestIntentIsIdempotentOnRequestID(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now()

	created, err := s.CreateIntent(ctx, testIntent("req-1", now), nil)
	if err != nil || !created {
		t.Fatalf("first intent: %v %v", created, err)
	}
	created, err = s.CreateIntent(ctx, testIntent("req-1", now), nil)
	if err != nil || created {
		t.Fatalf("a retry makes no second event: %v %v", created, err)
	}
	// Even a retry that disagrees on occurred_at is the same request.
	created, err = s.CreateIntent(ctx, testIntent("req-1", now.Add(time.Second)), nil)
	if err != nil || created {
		t.Fatalf("request_id alone is the dedupe: %v %v", created, err)
	}

	list, _, err := s.List(ctx, Filter{Log: "01o", NodeRead: true, Limit: 10})
	if err != nil || len(list) != 1 || list[0].Outcome.Outcome != OutcomePending || list[0].Status != nil {
		t.Fatalf("one pending event: %v %+v", err, list)
	}
	if e := list[0]; e.ID != strings.ToLower(e.ID) || !id.Valid(e.ID) {
		t.Fatalf("the event id is a lowercase ULID: %s", e.ID)
	}
}

func TestOutcomeAppliesOnce(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	if _, err := s.CreateIntent(ctx, testIntent("req-1", now), nil); err != nil {
		t.Fatal(err)
	}

	first := &Outcome{EventOccurredAt: &now, Outcome: OutcomeResponded, Status: intPtr(200), Details: json.RawMessage(`{"role":{"from":"developer","to":"admin"}}`)}
	if r, err := s.ApplyOutcome(ctx, "req-1", first); err != nil || r != metrics.OutcomeApplied {
		t.Fatalf("apply: %v %v", r, err)
	}
	if r, err := s.ApplyOutcome(ctx, "req-1", &Outcome{EventOccurredAt: &now, Outcome: OutcomeNoResponse, Status: intPtr(502)}); err != nil || r != metrics.OutcomeFinal {
		t.Fatalf("a second outcome changes nothing: %v %v", r, err)
	}
	if r, err := s.ApplyOutcome(ctx, "req-1", &Outcome{Outcome: OutcomeNoResponse, Status: intPtr(502)}); err != nil || r != metrics.OutcomeFinal {
		t.Fatalf("a second outcome without occurred_at also changes nothing: %v %v", r, err)
	}
	if _, err := s.ApplyOutcome(ctx, "nope", first); !stderrors.Is(err, ErrNotFound) {
		t.Fatalf("no intent: %v", err)
	}
	if _, err := s.ApplyOutcome(ctx, "nope", &Outcome{Outcome: OutcomeResponded, Status: intPtr(200)}); !stderrors.Is(err, ErrNotFound) {
		t.Fatalf("no intent without occurred_at: %v", err)
	}

	list, _, err := s.List(ctx, Filter{Log: "01o", NodeRead: true, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	e := list[0]
	var details map[string]map[string]string
	if err := json.Unmarshal(e.Details, &details); err != nil {
		t.Fatal(err)
	}
	if e.Outcome.Outcome != OutcomeResponded || *e.Status != 200 || details["role"]["to"] != "admin" {
		t.Fatalf("the first outcome stands: %+v %s", e.Outcome, e.Details)
	}
}

// A gateway refusal is one write, final: no outcome changes it.
func TestRejectedIntentIsFinal(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	created, err := s.CreateIntent(ctx, testIntent("req-r", time.Now()), &Outcome{Outcome: OutcomeRejected, Status: intPtr(403)})
	if err != nil || !created {
		t.Fatalf("rejected: %v %v", created, err)
	}
	if r, err := s.ApplyOutcome(ctx, "req-r", &Outcome{Outcome: OutcomeResponded, Status: intPtr(200)}); err != nil || r != metrics.OutcomeFinal {
		t.Fatalf("an outcome on a refusal: %v %v", r, err)
	}
	for _, log := range []string{"01o", "01p"} {
		list, _, err := s.List(ctx, Filter{Log: log, NodeRead: true, Status: intPtr(403), Limit: 10})
		if err != nil || len(list) != 1 || list[0].Outcome.Outcome != OutcomeRejected || *list[0].Status != 403 {
			t.Fatalf("%s's log: %v %+v", log, err, list)
		}
	}
}

func TestEventsAreAppendOnly(t *testing.T) {
	s, pool := newTestStore(t)
	ctx := context.Background()
	for _, id := range []string{"pending", "final"} {
		if _, err := s.CreateIntent(ctx, testIntent(id, time.Now()), nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.ApplyOutcome(ctx, "final", &Outcome{Outcome: OutcomeRejected, Status: intPtr(403)}); err != nil {
		t.Fatal(err)
	}

	for name, sql := range map[string]string{
		"rewrite a final outcome":    `UPDATE audit_events SET status = 200 WHERE request_id = 'final'`,
		"change the actor":           `UPDATE audit_events SET actor_member_id = '01x', outcome = 'rejected', status = 403 WHERE request_id = 'pending'`,
		"change the key":             `UPDATE audit_events SET actor_key_id = '01x', outcome = 'rejected', status = 403 WHERE request_id = 'pending'`,
		"change the chain":           `UPDATE audit_events SET nodes = '[]', outcome = 'rejected', status = 403 WHERE request_id = 'pending'`,
		"set pending without result": `UPDATE audit_events SET status = 200 WHERE request_id = 'pending'`,
		"delete":                     `DELETE FROM audit_events WHERE request_id = 'final'`,
		"move a log key":             `UPDATE audit_log_keys SET log = '01x'`,
		"delete a log key":           `DELETE FROM audit_log_keys`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := pool.Exec(ctx, sql); err == nil {
				t.Fatal("the guard trigger allowed it")
			}
		})
	}
}

func TestListNewestFirstWithFilters(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Millisecond)

	for i := 0; i < 5; i++ {
		in := testIntent(fmt.Sprintf("req-%d", i), base.Add(time.Duration(i)*time.Minute))
		if i == 3 {
			in.Actor.MemberID = strPtr("01other")
			in.Params = map[string]string{"binding_id": "01b3"}
		}
		if _, err := s.CreateIntent(ctx, in, nil); err != nil {
			t.Fatal(err)
		}
	}
	for i, status := range []int{200, 403} {
		out := &Outcome{Outcome: OutcomeResponded, Status: intPtr(status)}
		if i == 0 {
			out.CreatedID = strPtr("01created")
		}
		if _, err := s.ApplyOutcome(ctx, fmt.Sprintf("req-%d", i), out); err != nil {
			t.Fatal(err)
		}
	}
	other := testIntent("req-other-org", base)
	other.RootID = strPtr("01o2")
	other.Nodes = []Node{{Kind: "organization", ID: "01o2"}}
	if _, err := s.CreateIntent(ctx, other, nil); err != nil {
		t.Fatal(err)
	}

	page, hasMore, err := s.List(ctx, Filter{Log: "01o", NodeRead: true, Limit: 2})
	if err != nil || !hasMore || len(page) != 2 || *page[0].RequestID != "req-4" || *page[1].RequestID != "req-3" {
		t.Fatalf("first page: %v %v %+v", err, hasMore, page)
	}
	page, hasMore, err = s.List(ctx, Filter{Log: "01o", NodeRead: true, Limit: 10, StartingAfter: page[1].ID})
	if err != nil || hasMore || len(page) != 3 || *page[0].RequestID != "req-2" || *page[2].RequestID != "req-0" {
		t.Fatalf("next page walks to older events: %v %v %+v", err, hasMore, page)
	}

	for name, tc := range map[string]struct {
		f    Filter
		want []string
	}{
		"actor":   {Filter{ActorMemberID: "01other"}, []string{"req-3"}},
		"param":   {Filter{Params: map[string]string{"binding_id": "01b3"}}, []string{"req-3"}},
		"route":   {Filter{Route: "/orgs/{organization}/projects/{project}/bindings/{binding_id}", Method: "PATCH"}, []string{"req-4", "req-3", "req-2", "req-1", "req-0"}},
		"outcome": {Filter{Outcome: OutcomeResponded}, []string{"req-1", "req-0"}},
		"status":  {Filter{Status: intPtr(403)}, []string{"req-1"}},
		"created": {Filter{CreatedID: "01created"}, []string{"req-0"}},
		"request": {Filter{RequestID: "req-other-org"}, nil},
		"window": {Filter{
			OccurredAfter:  ptrTime(base.Add(time.Minute)),
			OccurredBefore: ptrTime(base.Add(3 * time.Minute)),
		}, []string{"req-2", "req-1"}},
	} {
		t.Run(name, func(t *testing.T) {
			tc.f.Log, tc.f.NodeRead, tc.f.Limit = "01o", true, 10
			list, _, err := s.List(ctx, tc.f)
			if got := requestIDs(list); err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("want %v, got %v (%v)", tc.want, got, err)
			}
		})
	}
}

func TestIntentCreatesMissingPartition(t *testing.T) {
	s, pool := newTestStore(t)
	ctx := context.Background()
	// Maintenance covers last month through two ahead. Three ahead is missing.
	far := monthStart(time.Now()).AddDate(0, 3, 1)
	if _, err := s.CreateIntent(ctx, testIntent("req-far", far), nil); err != nil {
		t.Fatalf("intent outside the maintained months: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE request_id = 'req-far'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("stored: %d %v", n, err)
	}
	if list, _, err := s.List(ctx, Filter{Log: "01p", NodeRead: true, Limit: 10}); err != nil || len(list) != 1 {
		t.Fatalf("in its logs: %v %+v", err, list)
	}
}

func TestEnsurePartitionsAcrossMonthEnds(t *testing.T) {
	s, pool := newTestStore(t)
	ctx := context.Background()
	// From March 31, last month is February: AddDate on the 31st would skip it.
	if err := s.EnsureAround(ctx, time.Date(2027, 3, 31, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"audit_events_y2027m02", "audit_log_keys_y2027m02"} {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil || !exists {
			t.Fatalf("%s: %v %v", table, exists, err)
		}
	}
}

// A node's read is its events and everything below it, and the event that
// created it; a person's is their user routes' events. Neither sees another
// tree's.
func TestReadsByNode(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Hour)

	write := func(requestID string, chain ...Node) {
		t.Helper()
		in := testIntent(requestID, base)
		base = base.Add(time.Second)
		in.RootID, in.Nodes = &chain[0].ID, chain
		if _, err := s.CreateIntent(ctx, in, nil); err != nil {
			t.Fatal(err)
		}
	}
	org, web, api := Node{"organization", "01o"}, Node{"project", "01web"}, Node{"project", "01api"}
	env := Node{"environment", "01env"}
	write("on-org", org)
	write("create-web", org)
	if _, err := s.ApplyOutcome(ctx, "create-web", &Outcome{Outcome: OutcomeResponded, Status: intPtr(201), CreatedID: strPtr("01web")}); err != nil {
		t.Fatal(err)
	}
	write("on-web", org, web)
	write("on-api", org, api)
	write("on-env", org, api, env)
	write("other-org", Node{"organization", "01o2"})
	if _, err := s.CreateIntent(ctx, userEvent("user-route", base), nil); err != nil {
		t.Fatal(err)
	}

	for log, want := range map[string][]string{
		"01o":   {"on-env", "on-api", "on-web", "create-web", "on-org"},
		"01web": {"on-web", "create-web"},
		"01api": {"on-env", "on-api"},
		"01env": {"on-env"},
		"01o2":  {"other-org"},
		"01x":   nil,
	} {
		list, _, err := s.List(ctx, Filter{Log: log, NodeRead: true, Limit: 10})
		if got := requestIDs(list); err != nil || !slices.Equal(got, want) {
			t.Fatalf("%s: %v, want %v (%v)", log, got, want, err)
		}
	}
	mine, _, err := s.List(ctx, Filter{Log: UserLog("01u"), Limit: 10})
	if err != nil || len(mine) != 1 || *mine[0].RequestID != "user-route" || mine[0].RootID != nil || len(mine[0].Nodes) != 0 ||
		*mine[0].Actor.UserID != "01u" || mine[0].Actor.MemberID != nil {
		t.Fatalf("person's log: %v %+v", err, mine)
	}
	list, _, err := s.List(ctx, Filter{Log: "01env", NodeRead: true, Limit: 10})
	if err != nil || !slices.Equal(list[0].Nodes, []Node{org, api, env}) || *list[0].RootID != "01o" {
		t.Fatalf("chain kept root first: %v %+v", err, list)
	}
}

// A user route that changed a tree is in each named node's log, with the
// named member as its actor there and no user id. The person's log keeps the
// user id.
func TestUserRouteEventIsInTheNamedNodeIDsLogs(t *testing.T) {
	s, pool := newTestStore(t)
	ctx := context.Background()
	now := time.Now()

	if _, err := s.CreateIntent(ctx, userEvent("redeem", now), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateIntent(ctx, testIntent("tree", now), nil); err != nil {
		t.Fatal(err)
	}
	named := &Outcome{Outcome: OutcomeResponded, Status: intPtr(201), NamedNodeIDs: []string{"01n", "01np"}, NamedMemberID: strPtr("01nm")}
	if _, err := s.ApplyOutcome(ctx, "redeem", named); err != nil {
		t.Fatal(err)
	}
	// A tree route's event is in its chain's logs; named nodes are ignored.
	if _, err := s.ApplyOutcome(ctx, "tree", named); err != nil {
		t.Fatal(err)
	}

	mine, _, err := s.List(ctx, Filter{Log: UserLog("01u"), Limit: 10})
	if err != nil || len(mine) != 1 || *mine[0].Actor.UserID != "01u" || mine[0].Actor.MemberID != nil ||
		!slices.Equal(mine[0].NamedNodeIDs, []string{"01n", "01np"}) || *mine[0].NamedMemberID != "01nm" {
		t.Fatalf("person's log: %v %+v", err, mine)
	}
	for _, log := range []string{"01n", "01np"} {
		theirs, _, err := s.List(ctx, Filter{Log: log, NodeRead: true, Limit: 10})
		if err != nil || len(theirs) != 1 || *theirs[0].RequestID != "redeem" || theirs[0].Actor.Type != ActorMember || *theirs[0].Actor.MemberID != "01nm" || theirs[0].Actor.UserID != nil {
			t.Fatalf("%s's log: %v %+v", log, err, theirs)
		}
		for actor, want := range map[string]int{"01nm": 1, "01u": 0} {
			list, _, err := s.List(ctx, Filter{Log: log, NodeRead: true, ActorMemberID: actor, Limit: 10})
			if err != nil || len(list) != want {
				t.Fatalf("actor %s in %s's log: %v %+v", actor, log, err, list)
			}
		}
	}
	tree, _, err := s.List(ctx, Filter{Log: "01o", NodeRead: true, Limit: 10})
	if err != nil || len(tree) != 1 || len(tree[0].NamedNodeIDs) != 0 || tree[0].NamedMemberID != nil || *tree[0].Actor.MemberID != "01m" {
		t.Fatalf("tree event unchanged: %v %+v", err, tree)
	}

	if _, err := pool.Exec(ctx, `UPDATE audit_events SET named_node_ids = '{01x}' WHERE request_id = 'redeem'`); err == nil {
		t.Fatal("a final event's named nodes changed")
	}
}

// The table has no checks between fields: what the gateway sends is stored
// and read back as sent.
func TestStoresWhatItsSent(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	in := &Intent{
		Source:     SourceGateway,
		RequestID:  strPtr("odd"),
		OccurredAt: time.Now().UTC().Truncate(time.Millisecond),
		Nodes:      []Node{{Kind: "organization", ID: "01o"}},
		Actor:      Actor{Type: ActorMember, MemberID: strPtr("01m"), UserID: strPtr("01u"), AuthType: strPtr("mtls"), KeyID: strPtr("01k")},
		Service:    "e10s",
		Params:     map[string]string{},
	}
	in.RootID = &in.Nodes[0].ID
	if _, err := s.CreateIntent(ctx, in, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyOutcome(ctx, "odd", &Outcome{Outcome: "timed_out", Details: json.RawMessage(`{"a":1}`), CreatedID: strPtr("01c")}); err != nil {
		t.Fatal(err)
	}
	list, _, err := s.List(ctx, Filter{Log: "01c", NodeRead: true, Limit: 10})
	if err != nil || len(list) != 1 {
		t.Fatalf("created_id's log: %v %+v", err, list)
	}
	e := list[0]
	if *e.Actor.AuthType != "mtls" || *e.Actor.KeyID != "01k" || e.Method != nil || e.Route != nil || e.IP != nil ||
		e.Outcome.Outcome != "timed_out" || e.Status != nil {
		t.Fatalf("stored as sent: %+v", e)
	}
}

// Export returns finalized events in commit (finalized_seq) order, never pending
// events, even when an older intent finalizes after a newer one.
func TestExportCommitOrderAndCursorAhead(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Minute).UTC().Truncate(time.Millisecond)

	// Two pending intents: req-slow starts first, req-fast starts second.
	if _, err := s.CreateIntent(ctx, testIntent("req-slow", base), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateIntent(ctx, testIntent("req-fast", base.Add(time.Second)), nil); err != nil {
		t.Fatal(err)
	}
	// While both are pending, export is empty and head stays 0.
	head, err := s.ExportHead(ctx)
	if err != nil || head != 0 {
		t.Fatalf("pending head: %v head=%d", err, head)
	}
	list, more, err := s.Export(ctx, 0, 10)
	if err != nil || len(list) != 0 || more {
		t.Fatalf("pending only: %v len=%d more=%v", err, len(list), more)
	}

	// req-fast finalizes first, then a single-write refusal, then req-slow.
	if _, err := s.ApplyOutcome(ctx, "req-fast", &Outcome{Outcome: OutcomeResponded, Status: intPtr(200)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateIntent(ctx, testIntent("req-refused", base.Add(2*time.Second)), &Outcome{Outcome: OutcomeRejected, Status: intPtr(403)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyOutcome(ctx, "req-slow", &Outcome{Outcome: OutcomeResponded, Status: intPtr(201)}); err != nil {
		t.Fatal(err)
	}

	// Page 1 (limit 2): req-fast, req-refused.
	p1, more1, err := s.Export(ctx, 0, 2)
	if err != nil || !more1 || !slices.Equal(requestIDs(p1), []string{"req-fast", "req-refused"}) {
		t.Fatalf("page 1: %v more=%v ids=%v", err, more1, requestIDs(p1))
	}
	c1 := *p1[len(p1)-1].FinalizedSeq
	// Page 2 from c1: req-slow (not missed despite older occurred_at / id).
	p2, more2, err := s.Export(ctx, c1, 10)
	if err != nil || more2 || !slices.Equal(requestIDs(p2), []string{"req-slow"}) {
		t.Fatalf("page 2: %v more=%v ids=%v", err, more2, requestIDs(p2))
	}
	c2 := *p2[len(p2)-1].FinalizedSeq
	if c2 <= c1 {
		t.Fatalf("seq did not advance: c1=%d c2=%d", c1, c2)
	}
	// Caught up.
	p3, more3, err := s.Export(ctx, c2, 10)
	if err != nil || len(p3) != 0 || more3 {
		t.Fatalf("caught up: %v len=%d more=%v", err, len(p3), more3)
	}
	head, err = s.ExportHead(ctx)
	if err != nil || head != c2 {
		t.Fatalf("head = %d, want %d (err=%v)", head, c2, err)
	}
}

func TestRecordServiceEventOutboxAndDedupe(t *testing.T) {
	s, pool := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	// A gateway event and a service outbox event sharing the same request_id
	// and timestamp must NOT collide.
	if created, err := s.CreateIntent(ctx, testIntent("req-shared", now), &Outcome{Outcome: OutcomeResponded, Status: intPtr(200)}); err != nil || !created {
		t.Fatalf("gateway intent: %v %v", created, err)
	}
	svcIn := &Intent{
		Source:         SourceService,
		RequestID:      strPtr("req-shared"),
		IdempotencyKey: strPtr("outbox-inv-1"),
		Action:         strPtr("invoice.finalized"),
		OccurredAt:     now,
		RootID:         strPtr("01o"),
		Nodes:          []Node{{Kind: "organization", ID: "01o"}},
		Actor:          Actor{Type: ActorSystem, Ref: strPtr("billing-worker")},
		Service:        "billing",
		Params:         map[string]string{},
	}
	svcOut := &Outcome{
		Outcome:   OutcomeRecorded,
		Details:   json.RawMessage(`{"amount_cents":4200}`),
		CreatedID: strPtr("01inv1"),
	}
	id1, created, err := s.RecordServiceEvent(ctx, svcIn, svcOut)
	if err != nil || !created || id1 == "" {
		t.Fatalf("first service write: id=%q created=%v err=%v", id1, created, err)
	}
	id2, created, err := s.RecordServiceEvent(ctx, svcIn, svcOut)
	if err != nil || created || id2 != id1 {
		t.Fatalf("duplicate service write: id=%q want=%q created=%v err=%v", id2, id1, created, err)
	}

	// Queryable by node, created_id, source=service, action=invoice.finalized.
	svcList, _, err := s.List(ctx, Filter{Log: "01inv1", NodeRead: true, Source: SourceService, Action: "invoice.finalized", Limit: 10})
	if err != nil || len(svcList) != 1 {
		t.Fatalf("service event list: %v %+v", err, svcList)
	}
	if e := svcList[0]; e.Source != SourceService || *e.Action != "invoice.finalized" || e.Actor.Type != ActorSystem || *e.Actor.Ref != "billing-worker" || e.Outcome.Outcome != OutcomeRecorded {
		t.Fatalf("service event shape: %+v", e)
	}

	// Service events arrive finalized and are immutable under audit_events_guard.
	if _, err := pool.Exec(ctx, `UPDATE audit_events SET details = '{}' WHERE id = $1`, id1); err == nil {
		t.Fatal("guard trigger allowed mutating a service event")
	}

	// Both gateway and service events stream on GET /internal/events in commit order.
	exported, _, err := s.Export(ctx, 0, 10)
	if err != nil || len(exported) != 2 || exported[0].Source != SourceGateway || exported[1].Source != SourceService {
		t.Fatalf("export: %v %+v", err, exported)
	}
}
