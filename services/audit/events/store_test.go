package events

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/audit/db"
	"github.com/plat5dev/plat5/audit/internal/id"
	"github.com/plat5dev/plat5/audit/metrics"
	"github.com/plat5dev/plat5/internal/svc/dbmigrate"
	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

var (
	sharedTestPool   *pgxpool.Pool
	sharedTestSchema string
)

func TestMain(m *testing.M) {
	dsn := dbmigrate.TestDatabaseURL("AUDIT_TEST_DATABASE_URL")
	if dsn != "" {
		ctx := context.Background()
		sharedTestSchema = fmt.Sprintf("audit_events_test_%d", time.Now().UnixNano())
		pool, err := db.ConnectSchema(ctx, dsn, sharedTestSchema)
		if err != nil {
			fmt.Fprintf(os.Stderr, "audit events TestMain connect: %v\n", err)
			os.Exit(1)
		}
		if err := db.MigrateSchema(ctx, pool, sharedTestSchema); err != nil {
			pool.Close()
			fmt.Fprintf(os.Stderr, "audit events TestMain migrate: %v\n", err)
			os.Exit(1)
		}
		if err := NewStore(pool).EnsureAround(ctx, time.Now()); err != nil {
			pool.Close()
			fmt.Fprintf(os.Stderr, "audit events TestMain ensure partitions: %v\n", err)
			os.Exit(1)
		}
		sharedTestPool = pool
	}

	code := m.Run()

	if sharedTestPool != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = sharedTestPool.Exec(ctx, "DROP SCHEMA "+pgx.Identifier{sharedTestSchema}.Sanitize()+" CASCADE")
		cancel()
		sharedTestPool.Close()
	}
	os.Exit(code)
}

// newTestStore resets the shared TestMain schema via TRUNCATE (Q-2) instead of
// migrating a brand-new schema per test, or skips if no test Postgres URL is set.
func newTestStore(t *testing.T) (*Store, *pgxpool.Pool) {
	t.Helper()
	if sharedTestPool == nil {
		t.Skip("AUDIT_TEST_DATABASE_URL / TEST_DATABASE_URL is unset")
	}
	ctx := context.Background()
	if _, err := sharedTestPool.Exec(ctx, `TRUNCATE audit_events, audit_log_keys, audit_export_index RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("truncate test tables: %v", err)
	}
	if _, err := sharedTestPool.Exec(ctx, `UPDATE audit_export_state SET pruned_through = NULL, pruned_xid = NULL, pruned_seq = NULL WHERE id = true`); err != nil {
		t.Fatalf("reset audit_export_state: %v", err)
	}
	s := NewStore(sharedTestPool)
	if err := s.EnsureAround(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	return s, sharedTestPool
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

func intPtr(i int) *int              { return &i }
func strPtr(s string) *string        { return &s }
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
	const orgID = "01j9zx4k7m2p5q8r1s3t6v9w0y"
	const proj2ID = "01j9zx5a7m2p5q8r1s3t6v9w0z"

	uOut := &Outcome{
		Outcome:       "responded",
		Status:        intPtr(201),
		Details:       json.RawMessage(`{"name":"acme"}`),
		CreatedID:     strPtr(orgID),
		NamedNodeIDs:  []string{orgID},
		NamedMemberID: strPtr("01mem"),
	}
	created, err := s.CreateIntent(ctx, userEvent("req-async-user", now), uOut)
	if err != nil || !created {
		t.Fatalf("completed user event: %v %v", created, err)
	}
	nodeList, _, err := s.List(ctx, Filter{Log: NodeLogKey(orgID), NodeRead: true, Limit: 10})
	if err != nil || len(nodeList) != 1 {
		t.Fatalf("expected event in named/created node log: %v %+v", err, nodeList)
	}
	if e := nodeList[0]; e.Outcome.Outcome != "responded" || *e.Status != 201 || string(e.Details) != `{"name": "acme"}` ||
		*e.CreatedID != orgID || *e.NamedMemberID != "01mem" {
		t.Fatalf("unexpected stored event: %+v", e)
	}

	projCreateIn := testIntent("req-async-tree", now)
	projCreateIn.Method = strPtr("POST")
	projCreateIn.Route = strPtr("/orgs/{organization}/projects")
	tOut := &Outcome{
		Outcome:       "responded",
		Status:        intPtr(201),
		Details:       json.RawMessage(`{"role":"admin"}`),
		CreatedID:     strPtr(proj2ID),
		NamedNodeIDs:  []string{"01ignored"},
		NamedMemberID: strPtr("01ignoredm"),
	}
	created, err = s.CreateIntent(ctx, projCreateIn, tOut)
	if err != nil || !created {
		t.Fatalf("completed tree event: %v %v", created, err)
	}
	createdList, _, err := s.List(ctx, Filter{Log: NodeLogKey(proj2ID), NodeRead: true, Limit: 10})
	if err != nil || len(createdList) != 1 || len(createdList[0].NamedNodeIDs) != 0 || createdList[0].NamedMemberID != nil {
		t.Fatalf("tree route created log / ignored named fields: %v %+v", err, createdList)
	}
	ignoredList, _, err := s.List(ctx, Filter{Log: NodeLogKey("01ignored"), NodeRead: true, Limit: 10})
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
	created, err = s.CreateIntent(ctx, testIntent("req-1", now.Add(time.Second)), nil)
	if err != nil || created {
		t.Fatalf("request_id alone is the dedupe: %v %v", created, err)
	}

	list, _, err := s.List(ctx, Filter{Log: NodeLogKey("01o"), NodeRead: true, Limit: 10})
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

	list, _, err := s.List(ctx, Filter{Log: NodeLogKey("01o"), NodeRead: true, Limit: 10})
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
		list, _, err := s.List(ctx, Filter{Log: NodeLogKey(log), NodeRead: true, Status: intPtr(403), Limit: 10})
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
		"forge finalized_seq":        `UPDATE audit_events SET outcome = 'responded', finalized_seq = 999 WHERE request_id = 'pending'`,
		"forge finalized_xid":        `UPDATE audit_events SET outcome = 'responded', finalized_xid = '999'::xid8 WHERE request_id = 'pending'`,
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

	page, hasMore, err := s.List(ctx, Filter{Log: NodeLogKey("01o"), NodeRead: true, Limit: 2})
	if err != nil || !hasMore || len(page) != 2 || *page[0].RequestID != "req-4" || *page[1].RequestID != "req-3" {
		t.Fatalf("first page: %v %v %+v", err, hasMore, page)
	}
	page, hasMore, err = s.List(ctx, Filter{Log: NodeLogKey("01o"), NodeRead: true, Limit: 10, StartingAfter: page[1].ID})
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
			tc.f.Log, tc.f.NodeRead, tc.f.Limit = NodeLogKey("01o"), true, 10
			list, _, err := s.List(ctx, tc.f)
			if got := requestIDs(list); err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("want %v, got %v (%v)", tc.want, got, err)
			}
		})
	}
}

// Regression test for ListNode actor_member_id filter/projection parity when
// root_id IS NULL and named_member_id IS NULL (COALESCE fallback to actor_member_id).
func TestListNodeActorFilterParityWhenNamedMemberNil(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	in := &Intent{
		Source:     SourceGateway,
		RequestID:  strPtr("req-rootless-member"),
		OccurredAt: now,
		RootID:     nil,
		Nodes:      []Node{},
		Actor:      Actor{Type: ActorMember, MemberID: strPtr("01m-fallback"), AuthType: strPtr(AuthMemberKey)},
		Service:    "identity",
		Params:     map[string]string{},
	}
	out := &Outcome{
		Outcome:      OutcomeResponded,
		Status:       intPtr(200),
		NamedNodeIDs: []string{"01n-parity"},
		// NamedMemberID intentionally nil
	}
	if created, err := s.CreateIntent(ctx, in, out); err != nil || !created {
		t.Fatalf("create intent: %v %v", created, err)
	}

	unfiltered, _, err := s.List(ctx, Filter{Log: NodeLogKey("01n-parity"), NodeRead: true, Limit: 10})
	if err != nil || len(unfiltered) != 1 || unfiltered[0].Actor.MemberID == nil || *unfiltered[0].Actor.MemberID != "01m-fallback" {
		t.Fatalf("unfiltered projection: %v %+v", err, unfiltered)
	}
	filtered, _, err := s.List(ctx, Filter{Log: NodeLogKey("01n-parity"), NodeRead: true, ActorMemberID: "01m-fallback", Limit: 10})
	if err != nil || len(filtered) != 1 || *filtered[0].RequestID != "req-rootless-member" {
		t.Fatalf("filtered query must match projected actor_member_id: %v %+v", err, filtered)
	}
}

func TestIntentCreatesMissingPartition(t *testing.T) {
	s, pool := newTestStore(t)
	ctx := context.Background()
	// Maintenance covers current month through two ahead. Four ahead is missing.
	far := monthStart(time.Now()).AddDate(0, 4, 1)
	if _, err := s.CreateIntent(ctx, testIntent("req-far", far), nil); err != nil {
		t.Fatalf("intent outside the maintained months: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE request_id = 'req-far'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("stored: %d %v", n, err)
	}
	if list, _, err := s.List(ctx, Filter{Log: NodeLogKey("01p"), NodeRead: true, Limit: 10}); err != nil || len(list) != 1 {
		t.Fatalf("in its logs: %v %+v", err, list)
	}
}

func TestEnsurePartitionsAcrossMonthEndsAndDoesNotRecreatePastMonth(t *testing.T) {
	s, pool := newTestStore(t)
	ctx := context.Background()
	// From Jan 31 of next year, EnsureAround covers Jan, Feb, Mar (AddDate on the 31st must not skip Feb).
	nextYear := time.Now().UTC().Year() + 1
	jan31 := time.Date(nextYear, 1, 31, 12, 0, 0, 0, time.UTC)
	if err := s.EnsureAround(ctx, jan31); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{
		fmt.Sprintf("audit_events_y%04dm01", nextYear),
		fmt.Sprintf("audit_events_y%04dm02", nextYear),
		fmt.Sprintf("audit_log_keys_y%04dm02", nextYear),
		fmt.Sprintf("audit_events_y%04dm03", nextYear),
	} {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil || !exists {
			t.Fatalf("%s: exists=%v err=%v", table, exists, err)
		}
	}
	// EnsureAround for a later month must NOT create/recreate the preceding month.
	later := monthStart(time.Now()).AddDate(0, 8, 14)
	prev := monthStart(later).AddDate(0, -1, 0)
	prevTable := fmt.Sprintf("audit_events_y%04dm%02d", prev.Year(), prev.Month())
	_, _ = pool.Exec(ctx, "DROP TABLE IF EXISTS "+pgx.Identifier{prevTable}.Sanitize())
	if err := s.EnsureAround(ctx, later); err != nil {
		t.Fatal(err)
	}
	var pastExists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, prevTable).Scan(&pastExists); err != nil {
		t.Fatal(err)
	}
	if pastExists {
		t.Fatalf("EnsureAround must not recreate previous month's partition %s", prevTable)
	}
}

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
	org := Node{"organization", "01jbw0rg000000000000000000"}
	web := Node{"project", "01jbx0pr000000000000000001"}
	api := Node{"project", "01jbx0pr000000000000000002"}
	env := Node{"environment", "01jbx1en000000000000000003"}
	org2 := Node{"organization", "01jbw0rg000000000000000004"}
	write("on-org", org)
	createWeb := testIntent("create-web", base)
	base = base.Add(time.Second)
	createWeb.RootID, createWeb.Nodes = &org.ID, []Node{org}
	createWeb.Method = strPtr("POST")
	createWeb.Route = strPtr("/orgs/{organization}/projects")
	if _, err := s.CreateIntent(ctx, createWeb, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyOutcome(ctx, "create-web", &Outcome{Outcome: OutcomeResponded, Status: intPtr(201), CreatedID: strPtr(web.ID)}); err != nil {
		t.Fatal(err)
	}
	write("on-web", org, web)
	write("on-api", org, api)
	write("on-env", org, api, env)
	write("other-org", org2)
	if _, err := s.CreateIntent(ctx, userEvent("user-route", base), nil); err != nil {
		t.Fatal(err)
	}

	for log, want := range map[string][]string{
		org.ID:  {"on-env", "on-api", "on-web", "create-web", "on-org"},
		web.ID:  {"on-web", "create-web"},
		api.ID:  {"on-env", "on-api"},
		env.ID:  {"on-env"},
		org2.ID: {"other-org"},
		"01x":   nil,
	} {
		list, _, err := s.List(ctx, Filter{Log: NodeLogKey(log), NodeRead: true, Limit: 10})
		if got := requestIDs(list); err != nil || !slices.Equal(got, want) {
			t.Fatalf("%s: %v, want %v (%v)", log, got, want, err)
		}
	}
	mine, _, err := s.List(ctx, Filter{Log: UserLog("01u"), Limit: 10})
	if err != nil || len(mine) != 1 || *mine[0].RequestID != "user-route" || mine[0].RootID != nil || len(mine[0].Nodes) != 0 ||
		*mine[0].Actor.UserID != "01u" || mine[0].Actor.MemberID != nil {
		t.Fatalf("person's log: %v %+v", err, mine)
	}
	list, _, err := s.List(ctx, Filter{Log: NodeLogKey(env.ID), NodeRead: true, Limit: 10})
	if err != nil || !slices.Equal(list[0].Nodes, []Node{org, api, env}) || *list[0].RootID != org.ID {
		t.Fatalf("chain kept root first: %v %+v", err, list)
	}
}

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
	if _, err := s.ApplyOutcome(ctx, "tree", named); err != nil {
		t.Fatal(err)
	}

	mine, _, err := s.List(ctx, Filter{Log: UserLog("01u"), Limit: 10})
	if err != nil || len(mine) != 1 || *mine[0].Actor.UserID != "01u" || mine[0].Actor.MemberID != nil ||
		!slices.Equal(mine[0].NamedNodeIDs, []string{"01n", "01np"}) || *mine[0].NamedMemberID != "01nm" {
		t.Fatalf("person's log: %v %+v", err, mine)
	}
	for _, log := range []string{"01n", "01np"} {
		theirs, _, err := s.List(ctx, Filter{Log: NodeLogKey(log), NodeRead: true, Limit: 10})
		if err != nil || len(theirs) != 1 || *theirs[0].RequestID != "redeem" || theirs[0].Actor.Type != ActorMember || *theirs[0].Actor.MemberID != "01nm" || theirs[0].Actor.UserID != nil {
			t.Fatalf("%s's log: %v %+v", log, err, theirs)
		}
		for actor, want := range map[string]int{"01nm": 1, "01u": 0} {
			list, _, err := s.List(ctx, Filter{Log: NodeLogKey(log), NodeRead: true, ActorMemberID: actor, Limit: 10})
			if err != nil || len(list) != want {
				t.Fatalf("actor %s in %s's log: %v %+v", actor, log, err, list)
			}
		}
	}
	tree, _, err := s.List(ctx, Filter{Log: NodeLogKey("01o"), NodeRead: true, Limit: 10})
	if err != nil || len(tree) != 1 || len(tree[0].NamedNodeIDs) != 0 || tree[0].NamedMemberID != nil || *tree[0].Actor.MemberID != "01m" {
		t.Fatalf("tree event unchanged: %v %+v", err, tree)
	}

	if _, err := pool.Exec(ctx, `UPDATE audit_events SET named_node_ids = '{01x}' WHERE request_id = 'redeem'`); err == nil {
		t.Fatal("a final event's named nodes changed")
	}
}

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
	// Non-identity service created_id (including a user: collision attempt) is stored
	// on the event row but MUST NOT poison audit_log_keys for another user or node.
	if _, err := s.ApplyOutcome(ctx, "odd", &Outcome{Outcome: OutcomeNoResponse, Details: json.RawMessage(`{"a":1}`), CreatedID: strPtr("user:victim")}); err != nil {
		t.Fatal(err)
	}
	list, _, err := s.List(ctx, Filter{Log: NodeLogKey("01o"), NodeRead: true, CreatedID: "user:victim", Limit: 10})
	if err != nil || len(list) != 1 {
		t.Fatalf("org log with created_id filter: %v %+v", err, list)
	}
	e := list[0]
	if *e.Actor.AuthType != "mtls" || *e.Actor.KeyID != "01k" || e.Method != nil || e.Route != nil || e.IP != nil ||
		e.Outcome.Outcome != OutcomeNoResponse || e.Status != nil {
		t.Fatalf("stored as sent: %+v", e)
	}
	victimList, _, err := s.List(ctx, Filter{Log: UserLogKey("victim"), Limit: 10})
	if err != nil || len(victimList) != 0 {
		t.Fatalf("created_id poisoned victim user log: %v %+v", err, victimList)
	}
}

// Export returns universally visible finalized events in commit-visibility
// (finalized_xid, finalized_seq) order with opaque "<timeline>:<xid8>:<seq>" cursors.
func TestExportCommitVisibilityOrder(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Minute).UTC().Truncate(time.Millisecond)

	if _, err := s.CreateIntent(ctx, testIntent("req-slow", base), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateIntent(ctx, testIntent("req-fast", base.Add(time.Second)), nil); err != nil {
		t.Fatal(err)
	}
	// While both are pending, export is empty and head has Xid=0, Seq=0.
	head, err := s.ExportHead(ctx)
	if err != nil || head.Timeline == "" || head.Xid != 0 || head.Seq != 0 {
		t.Fatalf("pending head: err=%v head=%+v", err, head)
	}
	list, more, err := s.Export(ctx, feedhead.Cursor{}, 10)
	if err != nil || len(list) != 0 || more {
		t.Fatalf("pending only: %v len=%d more=%v", err, len(list), more)
	}

	if _, err := s.ApplyOutcome(ctx, "req-fast", &Outcome{Outcome: OutcomeResponded, Status: intPtr(200)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateIntent(ctx, testIntent("req-refused", base.Add(2*time.Second)), &Outcome{Outcome: OutcomeRejected, Status: intPtr(403)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApplyOutcome(ctx, "req-slow", &Outcome{Outcome: OutcomeResponded, Status: intPtr(201)}); err != nil {
		t.Fatal(err)
	}

	p1, more1, err := s.Export(ctx, feedhead.Cursor{}, 2)
	if err != nil || !more1 || !slices.Equal(requestIDs(p1), []string{"req-fast", "req-refused"}) {
		t.Fatalf("page 1: %v more=%v ids=%v", err, more1, requestIDs(p1))
	}
	c1 := p1[len(p1)-1].ExportCursor
	if c1.Timeline != head.Timeline || c1.Xid == 0 || c1.Seq == 0 {
		t.Fatalf("invalid opaque cursor c1: %+v", c1)
	}

	p2, more2, err := s.Export(ctx, c1, 10)
	if err != nil || more2 || !slices.Equal(requestIDs(p2), []string{"req-slow"}) {
		t.Fatalf("page 2: %v more=%v ids=%v", err, more2, requestIDs(p2))
	}
	c2 := p2[len(p2)-1].ExportCursor
	if c2.Compare(c1) <= 0 {
		t.Fatalf("cursor did not advance: c1=%+v c2=%+v", c1, c2)
	}
	p3, more3, err := s.Export(ctx, c2, 10)
	if err != nil || len(p3) != 0 || more3 {
		t.Fatalf("caught up: %v len=%d more=%v", err, len(p3), more3)
	}
	head, err = s.ExportHead(ctx)
	if err != nil || head != c2 {
		t.Fatalf("head = %+v, want %+v (err=%v)", head, c2, err)
	}
}

// SweepStalePending finalizes abandoned pending intents to no_response so WORM
// export receives them without touching fresh pending intents (P4-2).
func TestSweepStalePending(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	if _, err := s.CreateIntent(ctx, testIntent("req-stale", now.Add(-30*time.Minute)), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateIntent(ctx, testIntent("req-fresh", now.Add(-1*time.Minute)), nil); err != nil {
		t.Fatal(err)
	}

	swept, err := s.SweepStalePending(ctx, 15*time.Minute, 100)
	if err != nil || swept != 1 {
		t.Fatalf("SweepStalePending: swept=%d err=%v", swept, err)
	}

	exported, _, err := s.Export(ctx, feedhead.Cursor{}, 10)
	if err != nil || len(exported) != 1 || *exported[0].RequestID != "req-stale" || exported[0].Outcome.Outcome != OutcomeNoResponse || exported[0].Status != nil {
		t.Fatalf("exported after sweep: err=%v list=%+v", err, exported)
	}
	fresh, _, err := s.List(ctx, Filter{Log: NodeLogKey("01o"), NodeRead: true, RequestID: "req-fresh", Limit: 10})
	if err != nil || len(fresh) != 1 || fresh[0].Outcome.Outcome != OutcomePending {
		t.Fatalf("fresh intent must remain pending: err=%v list=%+v", err, fresh)
	}
}

func TestRecordServiceEventOutboxAndConcurrentDedupe(t *testing.T) {
	s, pool := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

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

	// Race 8 concurrent goroutines on the same idempotency_key: every caller
	// must receive a non-empty, identical event ID, with exactly 1 created=true.
	const racers = 8
	ids := make([]string, racers)
	createdFlags := make([]bool, racers)
	errs := make([]error, racers)
	var wg sync.WaitGroup
	for i := range racers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ids[idx], createdFlags[idx], errs[idx] = s.RecordServiceEvent(ctx, svcIn, svcOut)
		}(i)
	}
	wg.Wait()

	createdCount := 0
	var canonicalID string
	for i := range racers {
		if errs[i] != nil {
			t.Fatalf("racer %d error: %v", i, errs[i])
		}
		if ids[i] == "" {
			t.Fatalf("racer %d returned empty event ID", i)
		}
		if canonicalID == "" {
			canonicalID = ids[i]
		} else if ids[i] != canonicalID {
			t.Fatalf("racer %d got id %q, want %q", i, ids[i], canonicalID)
		}
		if createdFlags[i] {
			createdCount++
		}
	}
	if createdCount != 1 {
		t.Fatalf("want exactly 1 created=true, got %d", createdCount)
	}

	svcList, _, err := s.List(ctx, Filter{Log: NodeLogKey("01o"), NodeRead: true, Source: SourceService, Action: "invoice.finalized", CreatedID: "01inv1", Limit: 10})
	if err != nil || len(svcList) != 1 {
		t.Fatalf("service event list: %v %+v", err, svcList)
	}
	// Non-identity invoice created_id must not pollute audit_log_keys as a node log.
	if invLog, _, err := s.List(ctx, Filter{Log: NodeLogKey("01inv1"), NodeRead: true, Limit: 10}); err != nil || len(invLog) != 0 {
		t.Fatalf("non-identity created_id must not create node log key: %v %+v", err, invLog)
	}
	if e := svcList[0]; e.Source != SourceService || *e.Action != "invoice.finalized" || e.Actor.Type != ActorSystem || *e.Actor.Ref != "billing-worker" || e.Outcome.Outcome != OutcomeRecorded {
		t.Fatalf("service event shape: %+v", e)
	}

	if _, err := pool.Exec(ctx, `UPDATE audit_events SET details = '{}' WHERE id = $1`, canonicalID); err == nil {
		t.Fatal("guard trigger allowed mutating a service event")
	}

	exported, _, err := s.Export(ctx, feedhead.Cursor{}, 10)
	if err != nil || len(exported) != 2 || exported[0].Source != SourceGateway || exported[1].Source != SourceService {
		t.Fatalf("export: %v %+v", err, exported)
	}
}
