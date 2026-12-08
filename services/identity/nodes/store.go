// Package nodes is the tree: nodes of the deployment's kinds, their closure
// table, slugs and tombstones, soft delete, restore and purge
// (docs/concepts/lifecycle.md, docs/internals/identity-schema.md).
package nodes

import (
	"context"
	stderrors "errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/lifecycle"
	"github.com/plat5dev/plat5/identity/metrics"
)

const (
	StatusActive  = "active"
	StatusDeleted = "deleted"
	StatusPurged  = "purged"

	MaxDisplayNameLen = 128

	storeTracerName = "identity.nodes.store"
	purgeBatch      = 100
	purgeChunkSize  = 500
	maxSlugTries    = 1000
	slugAttempts    = 8
)

const (
	// treeLockSpace keys the per-tree advisory lock.
	treeLockSpace int32 = 0x706c6135 // "pla5"
	// slugLockSpace serializes concurrent auto-generated root slugs on the same base.
	slugLockSpace int32 = 0x706c6136 // "pla6"
	// sweeperLockSpace serializes periodic Sweeper ticks per schema across replicas.
	sweeperLockSpace int32 = 0x706c6137 // "pla7"
)

var ErrNotFound = stderrors.New("node not found")

type Node struct {
	ID            string
	Kind          string
	ParentID      *string
	RootID        string
	Slug          *string
	DisplayName   string
	Status        string
	RateLimitTier *string
	DeletedAt     *time.Time
	PurgeAfter    *time.Time
	DeletionID    *string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Store changes the tree. Every write that changes a tree's structure holds
// that tree's lock, so a create never lands under a node being deleted, and a
// delete or restore sees the whole subtree.
type Store struct {
	pool         *pgxpool.Pool
	tracer       trace.Tracer
	now          func() time.Time
	customClock  bool
	onInvalidate func()
	onEvent      func()
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, tracer: otel.Tracer(storeTracerName), now: time.Now}
}

// WithInvalidationNotifier registers a callback invoked after a transaction
// commits admit invalidations so local long-pollers wake immediately.
func (s *Store) WithInvalidationNotifier(fn func()) {
	s.onInvalidate = fn
}

// WithEventNotifier registers a callback invoked after a transaction commits
// lifecycle events so local long-pollers wake immediately.
func (s *Store) WithEventNotifier(fn func()) {
	s.onEvent = fn
}

func (s *Store) notify(ctx context.Context, res lifecycle.CommitResult) {
	if res.WroteEvents && s.onEvent != nil {
		s.onEvent()
	}
	if res.WroteInvalidations && s.onInvalidate != nil {
		s.onInvalidate()
	}
	lifecycle.NotifyCommit(ctx, s.pool, res)
}

// WithClock is the store with a fixed notion of now, for tests of grace.
func (s *Store) WithClock(now func() time.Time) *Store {
	c := *s
	c.now = now
	c.customClock = true
	return &c
}

// dbNow returns Postgres's authoritative now() in production to avoid clock
// skew across replicas, while honoring an injected WithClock in tests.
func (s *Store) dbNow(ctx context.Context, q dbx.Querier) (time.Time, error) {
	if s.customClock && s.now != nil {
		return s.now().UTC(), nil
	}
	var now time.Time
	if err := q.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		return time.Time{}, err
	}
	return now.UTC(), nil
}

const nodeColumns = `id, kind, parent_id, root_id, slug, display_name, status, rate_limit_tier, deleted_at, purge_after, deletion_id, created_at, updated_at`

// Columns is the node columns qualified by alias, in ScanNode's order.
func Columns(alias string) string {
	cols := strings.Split(nodeColumns, ", ")
	for i, c := range cols {
		cols[i] = alias + "." + c
	}
	return strings.Join(cols, ", ")
}

// ScanNode reads a node selected with Columns, followed by extra columns.
func ScanNode(row dbx.Scannable, extra ...any) (*Node, error) {
	var n Node
	dest := append([]any{&n.ID, &n.Kind, &n.ParentID, &n.RootID, &n.Slug, &n.DisplayName, &n.Status,
		&n.RateLimitTier, &n.DeletedAt, &n.PurgeAfter, &n.DeletionID, &n.CreatedAt, &n.UpdatedAt}, extra...)
	if err := row.Scan(dest...); err != nil {
		return nil, err
	}
	return &n, nil
}

func scanNode(row dbx.Scannable) (*Node, error) {
	return ScanNode(row)
}

// CreateInput is a new node. ParentID empty makes a root.
type CreateInput struct {
	ParentID    string
	Kind        string
	DisplayName string
	Slug        *string
}

// Create makes a node of a kind the config has, under a live parent of the
// kind's parent kind, with a slug fixed for good. It writes node.created.
func (s *Store) Create(ctx context.Context, snap *feed.Snapshot, in CreateInput) (*Node, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "create_node", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, op.Fail(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	n, err := s.CreateTx(ctx, tx, snap, in)
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	res, err := lifecycle.RecordCommit(ctx, tx, []lifecycle.Event{
		lifecycle.NodeEvent(lifecycle.TypeNodeCreated, n.Kind, n.ID, n.RootID, n.ParentID),
	}, nil)
	if err != nil {
		return nil, op.Fail(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, op.Fail(err)
	}
	s.notify(ctx, res)
	metrics.RecordNodeOps("created", 1)
	op.OK("created")
	return n, nil
}

// CreateTx is Create inside tx, holding the new node's tree lock, for a caller
// that writes more in the same transaction (the creator's binding). It doesn't
// write node.created: the caller does, after its own writes.
func (s *Store) CreateTx(ctx context.Context, tx pgx.Tx, snap *feed.Snapshot, in CreateInput) (*Node, error) {
	name, err := NormalizeDisplayName(in.DisplayName)
	if err != nil {
		return nil, err
	}
	kind, ok := snap.Kind(in.Kind)
	if !ok {
		return nil, KindNotHere(in.Kind)
	}
	if in.Slug != nil {
		if err := checkSlug(snap, *in.Slug); err != nil {
			return nil, err
		}
	}

	now := s.now().UTC()
	n := &Node{ID: id.New(), Kind: kind.Name, DisplayName: name, Status: StatusActive, CreatedAt: now, UpdatedAt: now}
	if in.ParentID == "" {
		if !kind.IsRoot() {
			return nil, KindNotHere(kind.Name)
		}
		n.RootID = n.ID
		if err := LockTrees(ctx, tx, []string{n.ID}); err != nil {
			return nil, err
		}
	} else {
		parent, err := s.LockedWritable(ctx, tx, in.ParentID)
		if err != nil {
			return nil, err
		}
		if kind.Parent != parent.Kind {
			return nil, KindNotHere(kind.Name)
		}
		if parent.Status != StatusActive {
			return nil, parentNotLive(parent)
		}
		n.ParentID = &parent.ID
		n.RootID = parent.RootID
	}

	if err := s.insertWithSlug(ctx, tx, snap, n, in.Slug); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO node_ancestors (node_id, ancestor_id, depth)
		SELECT $1, $1, 0
		UNION ALL
		SELECT $1, ancestor_id, depth + 1 FROM node_ancestors WHERE node_id = $2
	`, n.ID, n.ParentID); err != nil {
		return nil, err
	}
	return n, nil
}

// insertWithSlug inserts n with the slug asked for, or the first free one
// generated from its display name. Root tombstones and reserved slugs count as
// taken. Concurrent auto-generated root slugs on the same base serialize on an
// advisory lock so high-concurrency creation never exhausts retries.
func (s *Store) insertWithSlug(ctx context.Context, tx pgx.Tx, snap *feed.Snapshot, n *Node, asked *string) error {
	insert := func(slug string) error {
		sp, err := tx.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = sp.Rollback(ctx) }()
		if _, err := sp.Exec(ctx, `
			INSERT INTO nodes (id, kind, parent_id, root_id, slug, display_name, status, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, $7)
		`, n.ID, n.Kind, n.ParentID, n.RootID, slug, n.DisplayName, n.CreatedAt); err != nil {
			return err
		}
		return sp.Commit(ctx)
	}

	if asked != nil {
		if err := insert(*asked); err != nil {
			if dbx.IsUniqueViolation(err) {
				return slugTaken(*asked)
			}
			return err
		}
		n.Slug = asked
		return nil
	}

	base := baseSlug(n.DisplayName, n.Kind)
	parent := ""
	if n.ParentID != nil {
		parent = *n.ParentID
	} else {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`, slugLockSpace, n.Kind+":"+base); err != nil {
			return err
		}
	}
	for attempt := 0; attempt < slugAttempts; attempt++ {
		rows, err := tx.Query(ctx, `
			SELECT slug FROM nodes
			WHERE COALESCE(parent_id, '') = $1 AND kind = $2 AND (slug = $3 OR slug LIKE $3 || '-%')
		`, parent, n.Kind, base)
		if err != nil {
			return err
		}
		taken, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		used := make(map[string]bool, len(taken))
		for _, t := range taken {
			used[t] = true
		}
		for i := 1; i <= maxSlugTries; i++ {
			slug := candidate(base, i)
			if used[slug] || snap.ReservedSlugs[slug] {
				continue
			}
			err := insert(slug)
			if err == nil {
				n.Slug = &slug
				return nil
			}
			if !dbx.IsUniqueViolation(err) {
				return err
			}
			break // taken since the read: read again
		}
	}
	return fmt.Errorf("no free slug for %q", base)
}

func (s *Store) Get(ctx context.Context, nodeID string) (*Node, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "get_node", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	n, err := s.GetTx(ctx, s.pool, nodeID)
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	op.OK("ok")
	return n, nil
}

// GetTx reads one node on an existing transaction or pool so callers running in
// a RepeatableRead snapshot read the node from the same snapshot.
func (s *Store) GetTx(ctx context.Context, q dbx.Querier, nodeID string) (*Node, error) {
	if !id.Valid(nodeID) {
		return nil, ErrNotFound
	}
	n, err := scanNode(q.QueryRow(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id = $1`, nodeID))
	if dbx.IsNoRows(err) {
		return nil, ErrNotFound
	}
	return n, err
}

// ListFilter narrows GET /nodes. Empty fields don't filter.
type ListFilter struct {
	Kind     string
	ParentID string
	Status   string
}

// List is every node, unfiltered by access, id ascending.
func (s *Store) List(ctx context.Context, f ListFilter, limit int, startingAfter string) ([]*Node, bool, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "list_nodes", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	rows, err := s.pool.Query(ctx, `
		SELECT `+nodeColumns+` FROM nodes
		WHERE ($1 = '' OR kind = $1)
		  AND ($2 = '' OR parent_id = $2)
		  AND ($3 = '' OR status = $3)
		  AND ($4 = '' OR id > $4)
		ORDER BY id ASC
		LIMIT $5
	`, f.Kind, f.ParentID, f.Status, startingAfter, limit+1)
	if err != nil {
		return nil, false, op.Fail(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Node, error) { return scanNode(r) })
	if err != nil {
		return nil, false, op.Fail(err)
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	op.OK("ok")
	return out, hasMore, nil
}

// UpdateDisplayName sets a node's display name. It returns the name before.
func (s *Store) UpdateDisplayName(ctx context.Context, nodeID, name string) (string, *Node, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "update_node_display_name", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	name, err := NormalizeDisplayName(name)
	if err != nil {
		return "", nil, op.Expected("invalid", err)
	}
	if !id.Valid(nodeID) {
		return "", nil, op.Expected("not found", ErrNotFound)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", nil, op.Fail(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	locked, err := s.LockedWritable(ctx, tx, nodeID)
	if err != nil {
		return "", nil, op.Reject(err, ErrNotFound)
	}
	before := locked.DisplayName
	n, err := scanNode(tx.QueryRow(ctx, `
		UPDATE nodes SET display_name = $2, updated_at = CASE WHEN display_name = $2 THEN updated_at ELSE $3 END
		WHERE id = $1 RETURNING `+nodeColumns, nodeID, name, s.now().UTC()))
	if err != nil {
		return "", nil, op.Fail(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", nil, op.Fail(err)
	}
	op.OK("ok")
	return before, n, nil
}

// GetRateLimitTier returns a root node's opaque rate_limit_tier, or nil when
// unset. Non-root nodes return ErrNotFound.
func (s *Store) GetRateLimitTier(ctx context.Context, nodeID string) (*string, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "get_node_rate_limit_tier", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	n, err := s.GetTx(ctx, s.pool, nodeID)
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	if n.ParentID != nil {
		return nil, op.Expected("not root", ErrNotFound)
	}
	op.OK("ok")
	return n.RateLimitTier, nil
}

// ValidateRateLimitTier normalizes and validates an optional rate_limit_tier
// value against the deployment's configured tiers. Nil returns (nil, nil).
func ValidateRateLimitTier(snap *feed.Snapshot, tier *string) (*string, error) {
	if tier == nil {
		return nil, nil
	}
	t := strings.TrimSpace(*tier)
	if !rateLimitTierRe.MatchString(t) {
		return nil, errors.FieldError("rate_limit_tier", "Tier must be 1 to 64 lowercase letters, digits, ':', '.', '_' or '-'.")
	}
	if snap == nil || !snap.RateLimitTiers[t] {
		return nil, errors.FieldError("rate_limit_tier", fmt.Sprintf("Unknown rate limit tier %q.", t))
	}
	return &t, nil
}

// SetRateLimitTier sets or clears a root node's rate_limit_tier, validating
// non-nil values against the deployment's configured rate-limit tiers.
// Non-root nodes return ErrNotFound. Changing the tier emits a root admit invalidation.
func (s *Store) SetRateLimitTier(ctx context.Context, snap *feed.Snapshot, nodeID string, tier *string) (*string, *string, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "set_node_rate_limit_tier", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	normalized, err := ValidateRateLimitTier(snap, tier)
	if err != nil {
		return nil, nil, op.Expected("invalid", err)
	}
	if !id.Valid(nodeID) {
		return nil, nil, op.Expected("not found", ErrNotFound)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, op.Fail(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	locked, err := s.LockedWritable(ctx, tx, nodeID)
	if err != nil {
		return nil, nil, op.Reject(err, ErrNotFound)
	}
	if locked.ParentID != nil {
		return nil, nil, op.Expected("not root", ErrNotFound)
	}
	before := locked.RateLimitTier
	if _, err := tx.Exec(ctx, `
		UPDATE nodes
		SET rate_limit_tier = $2,
		    updated_at = CASE WHEN rate_limit_tier IS NOT DISTINCT FROM $2 THEN updated_at ELSE $3 END
		WHERE id = $1
	`, nodeID, normalized, s.now().UTC()); err != nil {
		return nil, nil, op.Fail(err)
	}
	changed := (before == nil) != (normalized == nil) || (before != nil && normalized != nil && *before != *normalized)
	var commitRes lifecycle.CommitResult
	if changed {
		if commitRes, err = lifecycle.RecordCommit(ctx, tx, nil, []lifecycle.Invalidation{lifecycle.InvalidateRoot(locked.ID)}); err != nil {
			return nil, nil, op.Fail(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, op.Fail(err)
	}
	s.notify(ctx, commitRes)
	op.OK("ok")
	return before, normalized, nil
}

// Ancestor is one node above another, as the node shape lists it.
type Ancestor struct {
	ID          string
	Kind        string
	Slug        *string
	DisplayName string
}

// Ancestors reads each node's ancestors, root first, without the node itself.
func (s *Store) Ancestors(ctx context.Context, nodeIDs []string) (map[string][]Ancestor, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "node_ancestors", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()
	out := make(map[string][]Ancestor, len(nodeIDs))
	if len(nodeIDs) == 0 {
		op.OK("ok")
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT a.node_id, n.id, n.kind, n.slug, n.display_name
		FROM node_ancestors a JOIN nodes n ON n.id = a.ancestor_id
		WHERE a.node_id = ANY($1) AND a.depth > 0
		ORDER BY a.node_id, a.depth DESC
	`, nodeIDs)
	if err != nil {
		return nil, op.Fail(err)
	}
	var nodeID string
	var an Ancestor
	if _, err := pgx.ForEachRow(rows, []any{&nodeID, &an.ID, &an.Kind, &an.Slug, &an.DisplayName}, func() error {
		out[nodeID] = append(out[nodeID], an)
		return nil
	}); err != nil {
		return nil, op.Fail(err)
	}
	op.OK("ok")
	return out, nil
}

// LockedNode takes the lock on the node's tree, and on alsoLock's trees in
// the same order, then reads the node.
func (s *Store) LockedNode(ctx context.Context, tx pgx.Tx, nodeID string, alsoLock ...string) (*Node, error) {
	if !id.Valid(nodeID) {
		return nil, ErrNotFound
	}
	var rootID string
	err := tx.QueryRow(ctx, `SELECT root_id FROM nodes WHERE id = $1`, nodeID).Scan(&rootID)
	if dbx.IsNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := LockTrees(ctx, tx, append([]string{rootID}, alsoLock...)); err != nil {
		return nil, err
	}
	return scanNode(tx.QueryRow(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id = $1`, nodeID))
}

// LockedWritable is LockedNode for a write to the node or to what hangs off
// it: a purged node is read-only, 409 NODE_PURGED.
func (s *Store) LockedWritable(ctx context.Context, tx pgx.Tx, nodeID string, alsoLock ...string) (*Node, error) {
	n, err := s.LockedNode(ctx, tx, nodeID, alsoLock...)
	if err != nil {
		return nil, err
	}
	if err := Writable(n); err != nil {
		return nil, err
	}
	return n, nil
}

// Writable refuses a write to a purged node, read under its tree's lock.
func Writable(n *Node) error {
	if n.Status == StatusPurged {
		return errors.NodePurgedError(n.Kind)
	}
	return nil
}

// LockTrees takes the per-tree locks in a fixed order, so two writers never
// wait on each other in a cycle.
func LockTrees(ctx context.Context, tx pgx.Tx, rootIDs []string) error {
	sorted := append([]string(nil), rootIDs...)
	sort.Strings(sorted)
	for i, r := range sorted {
		if i > 0 && r == sorted[i-1] {
			continue
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`, treeLockSpace, r); err != nil {
			return err
		}
	}
	return nil
}
