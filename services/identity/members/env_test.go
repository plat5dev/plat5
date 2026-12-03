package members

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/identity/access"
	apierrors "github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/auditx"
	"github.com/plat5dev/plat5/identity/internal/testdb"
	"github.com/plat5dev/plat5/identity/nodes"
	"github.com/plat5dev/plat5/identity/rbac"
)

// The rules of docs/concepts/access.md and docs/concepts/lifecycle.md#members,
// through the identity API (docs/reference/api/identity.md), against
// Postgres. TEST_DATABASE_URL runs them; without it they're skipped.

const testSchema = "identity_test_members"

// testConfig is a feed body: org > folder > project, and roles for each case.
const testConfig = `{
	"revision": 1, "deletion_grace": "30d", "reserved_slugs": ["new"],
	"rate_limit_tiers": ["enterprise", "pro"],
	"kinds": {
		"organization": { "path": "/orgs/{organization}", "list_permission": "organization:read" },
		"folder": { "parent": "organization", "path": "/folders/{folder}", "list_permission": "folder:read" },
		"project": { "parent": "folder", "path": "/projects/{project}", "list_permission": "project:read" }
	},
	"roles": {
		"admin": { "permissions": ["*"], "bindable_at": ["organization", "folder", "project"] },
		"member": { "permissions": ["organization:read"], "bindable_at": ["organization"] },
		"developer": { "includes": ["member"], "permissions": ["project:read", "project:write"], "bindable_at": ["organization", "folder", "project"] },
		"viewer": { "permissions": ["project:read"], "bindable_at": ["project"] },
		"browser": { "permissions": ["folder:read"], "bindable_at": ["organization", "folder"] },
		"nobody": { "permissions": [], "bindable_at": ["organization"] },
		"gone_here": { "permissions": ["project:read"], "bindable_at": ["organization"] }
	},
	"creator_role": "admin"
}`

func parseConfig(t *testing.T, body string) *feed.Snapshot {
	t.Helper()
	s, err := feed.Parse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

type env struct {
	t     *testing.T
	ctx   context.Context
	pool  *pgxpool.Pool
	nodes *nodes.Store
	store *Store
	rbac  *rbac.Store
	src   *feed.Source
	clock *clock
	app   *fiber.App
	// internal is the internal port's /internal routes (admit and plan
	// counts) and its /access/v1 routes (access evaluation).
	internal *fiber.App
}

func setup(t *testing.T) *env {
	return setupWith(t, testConfig)
}

// setupWith is setup on another feed body.
func setupWith(t *testing.T, config string) *env {
	pool := testdb.Pool(t, testSchema)
	c := &clock{t: time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)}
	nodeStore := nodes.NewStore(pool).WithClock(c.now)
	src := feed.Static(parseConfig(t, config))
	memberStore := NewStore(pool, nodeStore, "plat5").WithClock(c.now)
	rbacStore := rbac.NewStore(pool, nodeStore).WithClock(c.now)
	nodeStore = memberStore.nodes
	e := &env{
		t: t, ctx: context.Background(), pool: pool, nodes: nodeStore, clock: c,
		src:   src,
		store: memberStore,
		rbac:  rbacStore,
	}
	e.app = fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	nodes.NewHandler(nodeStore, e.src).Mount(e.app)
	NewHandler(e.store, e.src).Mount(e.app)
	rbac.NewHandler(e.rbac, e.src).Mount(e.app)
	e.internal = fiber.New(fiber.Config{ErrorHandler: apierrors.FiberErrorHandler})
	accessHandler := access.NewHandler(access.NewStore(pool, "plat5", e.store).WithClock(c.now), e.src)
	accessHandler.MountInternal(e.internal.Group("/internal"))
	nodes.NewHandler(nodeStore, e.src).MountInternal(e.internal.Group("/internal"))
	accessHandler.MountAccess(e.internal.Group("/access/v1"))
	return e
}

func (e *env) snap() *feed.Snapshot { return e.src.Current() }

// --- fixtures ---

// person makes a person, as first sign-in will. It returns their user id.
func (e *env) person(subject string) string {
	e.t.Helper()
	w, err := e.store.begin(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	defer w.rollback(e.ctx)
	_, userID, err := e.store.ensureUser(e.ctx, w, "https://idp.test", subject)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := w.commit(e.ctx); err != nil {
		e.t.Fatal(err)
	}
	return userID
}

// userOf is the user id behind an IdP subject.
func (e *env) userOf(subject string) string {
	e.t.Helper()
	var userID string
	if err := e.pool.QueryRow(e.ctx, `
		SELECT p.user_id FROM principals p JOIN idp_links l ON l.principal_id = p.id WHERE l.subject = $1
	`, subject).Scan(&userID); err != nil {
		e.t.Fatalf("user of %s: %v", subject, err)
	}
	return userID
}

// memberOf is the active member of the person behind subject in root.
func (e *env) memberOf(root *nodes.Node, subject string) string {
	e.t.Helper()
	var id string
	if err := e.pool.QueryRow(e.ctx, `
		SELECT m.id FROM members m JOIN idp_links l ON l.principal_id = m.principal_id
		WHERE l.subject = $1 AND m.root_id = $2 AND m.removed_at IS NULL
	`, subject, root.ID).Scan(&id); err != nil {
		e.t.Fatalf("member of %s: %v", subject, err)
	}
	return id
}

// org creates an org as userID, who becomes its admin. It returns the org
// and the creator's member in it.
func (e *env) org(userID, name string) (*nodes.Node, string) {
	e.t.Helper()
	n, memberID, err := e.store.CreateRoot(e.ctx, e.snap(), nodes.CreateInput{Kind: "organization", DisplayName: name}, userID)
	if err != nil {
		e.t.Fatal(err)
	}
	return n, memberID
}

// child creates a node with no member behind it.
func (e *env) child(parent *nodes.Node, kind, name string) *nodes.Node {
	e.t.Helper()
	n, err := e.nodes.Create(e.ctx, e.snap(), nodes.CreateInput{ParentID: parent.ID, Kind: kind, DisplayName: name})
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

// join adds a person to a root with role. It returns their member there.
func (e *env) join(root *nodes.Node, subject, role string) string {
	e.t.Helper()
	m, _, err := e.store.AddMember(e.ctx, e.snap(), root.ID, AddMemberInput{Issuer: "https://idp.test", Subject: subject, Role: role})
	if err != nil {
		e.t.Fatalf("join %s: %v", subject, err)
	}
	return m.ID
}

func (e *env) bind(n *nodes.Node, memberID, role string) *rbac.Binding {
	e.t.Helper()
	b, err := e.rbac.CreateBinding(e.ctx, e.snap(), n.ID, memberID, role, nil)
	if err != nil {
		e.t.Fatalf("bind %s on %s: %v", role, n.ID, err)
	}
	return b
}

func (e *env) bindingOf(memberID, nodeID string) string {
	e.t.Helper()
	var id string
	if err := e.pool.QueryRow(e.ctx, `SELECT id FROM bindings WHERE member_id = $1 AND node_id = $2`, memberID, nodeID).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *env) userKey(userID string) string {
	e.t.Helper()
	k, err := e.store.CreateUserKey(e.ctx, userID, UserKeyCreate{})
	if err != nil {
		e.t.Fatal(err)
	}
	return k.Secret
}

func (e *env) memberKey(rootID, memberID string) string {
	e.t.Helper()
	k, err := e.store.CreateMemberKey(e.ctx, e.snap(), rootID, memberID, MemberKeyCreate{})
	if err != nil {
		e.t.Fatal(err)
	}
	return k.Secret
}

// serviceAccount makes one that belongs to n, with role there. It returns its member
// id and a key.
func (e *env) serviceAccount(n *nodes.Node, role string) (string, string) {
	e.t.Helper()
	sa, _, err := e.store.CreateServiceAccount(e.ctx, e.snap(), n.ID, "ci", role)
	if err != nil {
		e.t.Fatal(err)
	}
	k, err := e.store.CreateServiceAccountKey(e.ctx, e.snap(), n.ID, sa.ID, MemberKeyCreate{})
	if err != nil {
		e.t.Fatal(err)
	}
	return sa.ID, k.Secret
}

// invite makes an invite at n with role, one use, for a day.
func (e *env) invite(n *nodes.Node, role string, grants ...Grant) *Invite {
	e.t.Helper()
	one := 1
	inv, err := e.store.CreateInvite(e.ctx, e.snap(), n.ID, InviteInput{Role: role, Grants: grants, MaxUses: &one, ExpiresIn: 24 * time.Hour})
	if err != nil {
		e.t.Fatal(err)
	}
	return inv
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.pool.Exec(e.ctx, sql, args...); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

func (e *env) count(sql string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(e.ctx, sql, args...).Scan(&n); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func (e *env) removed(memberID string) bool {
	e.t.Helper()
	return e.count(`SELECT count(*) FROM members WHERE id = $1 AND removed_at IS NOT NULL`, memberID) == 1
}

// eventsAfter is the node and member events after id after, as
// "type [kind] id root" lines.
func (e *env) eventsAfter(after int64) []string {
	e.t.Helper()
	rows, err := e.pool.Query(e.ctx, `
		SELECT type, kind, COALESCE(node_id, member_id), root_id FROM events
		WHERE id > $1 AND type NOT LIKE 'user.%' ORDER BY id
	`, after)
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (string, error) {
		var typ, ref, root string
		var kind *string
		if err := r.Scan(&typ, &kind, &ref, &root); err != nil {
			return "", err
		}
		if kind != nil {
			typ += " " + *kind
		}
		return fmt.Sprintf("%s %s %s", typ, ref, root), nil
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// lastEvent is the log's head, so a test reads only the events after it.
func (e *env) lastEvent() int64 {
	e.t.Helper()
	var id int64
	if err := e.pool.QueryRow(e.ctx, `SELECT COALESCE(max(id), 0) FROM events`).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// userEventsAfter is the user events after id after, as "type user_id" lines.
func (e *env) userEventsAfter(after int64) []string {
	e.t.Helper()
	rows, err := e.pool.Query(e.ctx, `SELECT type || ' ' || user_id FROM events WHERE id > $1 AND type LIKE 'user.%' ORDER BY id`, after)
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// typesAfter is the types of every event after id after, in log order.
func (e *env) typesAfter(after int64) []string {
	e.t.Helper()
	rows, err := e.pool.Query(e.ctx, `SELECT type FROM events WHERE id > $1 ORDER BY id`, after)
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// occurredAt is the distinct occurred_at of the events after after: one value
// when one transaction wrote them all.
func (e *env) occurredAt(after int64) []time.Time {
	e.t.Helper()
	rows, err := e.pool.Query(e.ctx, `SELECT DISTINCT occurred_at FROM events WHERE id > $1`, after)
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// --- HTTP ---

type response struct {
	status  int
	body    map[string]any
	headers map[string]string
}

func (r response) str(key string) string {
	s, _ := r.body[key].(string)
	return s
}

func (r response) list(key string) []map[string]any {
	items, _ := r.body[key].([]any)
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		out = append(out, it.(map[string]any))
	}
	return out
}

func (r response) code() string {
	e, _ := r.body["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func (r response) details() map[string]any {
	e, _ := r.body["error"].(map[string]any)
	d, _ := e["details"].(map[string]any)
	return d
}

func (r response) message() string {
	e, _ := r.body["error"].(map[string]any)
	m, _ := e["message"].(string)
	return m
}

// call sends a request as a member (X-Plat5-Member-Id, "" for none).
func (e *env) call(method, path, member, body string) response {
	e.t.Helper()
	h := map[string]string{}
	if member != "" {
		h[MemberHeader] = member
	}
	return e.send(e.app, method, path, h, body)
}

// callUser sends a request as a user (X-Plat5-User-Id).
func (e *env) callUser(method, path, user, body string) response {
	e.t.Helper()
	return e.send(e.app, method, path, map[string]string{UserHeader: user}, body)
}

// callInternal sends a request to the internal port.
func (e *env) callInternal(method, path, body string) response {
	e.t.Helper()
	return e.send(e.internal, method, path, nil, body)
}

func (e *env) send(app *fiber.App, method, path string, headers map[string]string, body string) response {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := app.Test(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := response{status: resp.StatusCode, headers: map[string]string{}}
	for _, h := range []string{auditx.Header, auditx.CreatedHeader, auditx.NodesHeader, auditx.MemberHeader} {
		out.headers[h] = resp.Header.Get(h)
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.body); err != nil {
			e.t.Fatalf("%s %s: %s: %v", method, path, raw, err)
		}
	}
	return out
}

// expect fails unless r has status.
func (e *env) expect(r response, status int, what string) {
	e.t.Helper()
	if r.status != status {
		e.t.Fatalf("%s: status %d, want %d: %v", what, r.status, status, r.body)
	}
}

func ids(items []map[string]any) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it["id"].(string))
	}
	return out
}

// --- admit helpers for member/group/catalog tests ---

var admitFields = []string{"valid", "key_id", "root_allowed_cidrs", "nodes", "member_id", "user_id", "permissions"}

func gatewayStatus(r response, need any) int {
	if r.status != 200 {
		return 503
	}
	for _, f := range admitFields {
		if _, ok := r.body[f]; !ok {
			return 503
		}
	}
	if r.body["valid"] != true {
		return 401
	}
	if need == nil {
		if r.body["user_id"] == nil {
			return 403
		}
		return 200
	}
	if r.body["member_id"] == nil {
		return 403
	}
	if need == "any_member" {
		return 200
	}
	for _, p := range permissionsOf(r) {
		if p == "*" || slices.Contains(need.([]string), p) {
			return 200
		}
	}
	return 403
}

func permissionsOf(r response) []string {
	out := []string{}
	items, _ := r.body["permissions"].([]any)
	for _, it := range items {
		out = append(out, it.(string))
	}
	return out
}

func scopesOf(r response) []string {
	out := []string{}
	items, _ := r.body["credential_permissions"].([]any)
	for _, it := range items {
		out = append(out, it.(string))
	}
	return out
}

func (e *env) admit(body string) response {
	e.t.Helper()
	return e.callInternal("POST", "/internal/admit", body)
}

func admitBody(who string, allowDeleted bool, chain ...string) string {
	refs := []string{}
	for i := 0; i+1 < len(chain); i += 2 {
		refs = append(refs, fmt.Sprintf(`{"kind": %q, "ref": %q}`, chain[i], chain[i+1]))
	}
	return fmt.Sprintf(`{%s, "chain": [%s], "allow_deleted": %v}`, who, strings.Join(refs, ", "), allowDeleted)
}
