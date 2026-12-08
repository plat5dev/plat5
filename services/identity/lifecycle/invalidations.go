package lifecycle

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/internal/svc/feedhead"
)

// Invalidation scopes: every target is an id the gateway already receives from
// admit. A principal id never appears here.
const (
	ScopeKey    = "key"
	ScopeUser   = "user"
	ScopeMember = "member"
	ScopeRoot   = "root"

	InvalidationsPath     = "/internal/admit-invalidations"
	defaultInvalidLimit   = 500
	maxInvalidLimit       = 1000
	invalidationRetention = 24 * time.Hour
	pruneChunkSize        = 5000
)

// Invalidation is one commit-visibility ordered cache invalidation entry.
type Invalidation struct {
	ID     string          `json:"id"`
	Cursor feedhead.Cursor `json:"-"`
	Scope  string          `json:"scope"`
	Target string          `json:"target"`
}

func InvalidateKey(keyID string) Invalidation { return Invalidation{Scope: ScopeKey, Target: keyID} }
func InvalidateUser(userID string) Invalidation {
	return Invalidation{Scope: ScopeUser, Target: userID}
}
func InvalidateMember(memberID string) Invalidation {
	return Invalidation{Scope: ScopeMember, Target: memberID}
}
func InvalidateRoot(rootID string) Invalidation {
	return Invalidation{Scope: ScopeRoot, Target: rootID}
}

// InvalidationHeadExpr evaluates the current universally visible admit
// invalidation cursor as "<timeline>:<xid8>:<seq>" inside any SELECT query
// using that query's own Postgres snapshot (P4-1). Because it filters
// txid < pg_snapshot_xmin(pg_current_snapshot()), the returned xid is always
// <= xmin - 1 so no uncommitted concurrent mutation can ever be masked.
const InvalidationHeadExpr = `(SELECT st.timeline_id || ':' ||
	CASE
		WHEN h.txid IS NOT NULL AND (h.txid, h.id) > (st.pruned_xid, st.pruned_seq)
		THEN h.txid::text || ':' || h.id::text
		ELSE st.pruned_xid::text || ':' || st.pruned_seq::text
	END
FROM log_state st
LEFT JOIN LATERAL (
	SELECT txid, id
	FROM admit_invalidations
	WHERE txid < pg_snapshot_xmin(pg_current_snapshot())
	ORDER BY txid DESC, id DESC
	LIMIT 1
) h ON true
WHERE st.id = true)`

// ParseInvalidationCursor decodes the TEXT column produced by InvalidationHeadExpr.
func ParseInvalidationCursor(raw string) (feedhead.Cursor, error) {
	return feedhead.ParseCursor(raw)
}

func queueInvalidations(batch *pgx.Batch, invs []Invalidation) bool {
	if len(invs) == 0 {
		return false
	}
	if len(invs) == 1 {
		batch.Queue(`INSERT INTO admit_invalidations (scope, target) VALUES ($1, $2)`, invs[0].Scope, invs[0].Target)
		return true
	}
	type pair struct{ scope, target string }
	seen := make(map[pair]struct{}, len(invs))
	scopes := make([]string, 0, len(invs))
	targets := make([]string, 0, len(invs))
	for _, inv := range invs {
		k := pair{inv.Scope, inv.Target}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		scopes = append(scopes, inv.Scope)
		targets = append(targets, inv.Target)
	}
	batch.Queue(`
		INSERT INTO admit_invalidations (scope, target)
		SELECT u.scope, u.target
		FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS u(scope, target, ord)
		ORDER BY u.ord
	`, scopes, targets)
	return true
}

// InvalidationStore reads and prunes the admit_invalidations table.
type InvalidationStore struct {
	pool *pgxpool.Pool
}

func NewInvalidationStore(pool *pgxpool.Pool) *InvalidationStore {
	return &InvalidationStore{pool: pool}
}

// Pool returns the underlying Postgres pool (may be nil in unit tests).
func (s *InvalidationStore) Pool() *pgxpool.Pool {
	if s == nil {
		return nil
	}
	return s.pool
}

// Head returns the effective newest universally visible invalidation cursor.
func (s *InvalidationStore) Head(ctx context.Context) (feedhead.Cursor, error) {
	head, _, err := s.State(ctx)
	return head, err
}

// State returns (head, prunedCursor) from one Postgres snapshot. Head is always
// at least prunedCursor on log_state.timeline_id so pruning never moves head backward.
func (s *InvalidationStore) State(ctx context.Context) (head, pruned feedhead.Cursor, err error) {
	ctx, cancel := context.WithTimeout(ctx, dbx.DefaultTimeout)
	defer cancel()
	return queryInvalidationState(ctx, s.pool)
}

func queryInvalidationState(ctx context.Context, q dbx.Querier) (head, pruned feedhead.Cursor, err error) {
	var timeline, headXidStr, prunedXidStr string
	var headSeq, prunedSeq int64
	err = q.QueryRow(ctx, `
		SELECT
			st.timeline_id,
			COALESCE(h.txid::text, '0'),
			COALESCE(h.id, 0),
			st.pruned_xid::text,
			st.pruned_seq
		FROM log_state st
		LEFT JOIN LATERAL (
			SELECT txid, id
			FROM admit_invalidations
			WHERE txid < pg_snapshot_xmin(pg_current_snapshot())
			ORDER BY txid DESC, id DESC
			LIMIT 1
		) h ON true
		WHERE st.id = true
	`).Scan(&timeline, &headXidStr, &headSeq, &prunedXidStr, &prunedSeq)
	if err != nil {
		return feedhead.Cursor{}, feedhead.Cursor{}, err
	}
	headXid, err := strconv.ParseUint(headXidStr, 10, 64)
	if err != nil {
		return feedhead.Cursor{}, feedhead.Cursor{}, fmt.Errorf("parse head txid %q: %w", headXidStr, err)
	}
	prunedXid, err := strconv.ParseUint(prunedXidStr, 10, 64)
	if err != nil {
		return feedhead.Cursor{}, feedhead.Cursor{}, fmt.Errorf("parse pruned_xid %q: %w", prunedXidStr, err)
	}
	head = feedhead.Cursor{Timeline: timeline, Xid: headXid, Seq: headSeq}
	if prunedXid > 0 || prunedSeq > 0 {
		pruned = feedhead.Cursor{Timeline: timeline, Xid: prunedXid, Seq: prunedSeq}
		if pruned.Compare(head) > 0 {
			head = pruned
		}
	}
	return head, pruned, nil
}

// Poll reads (head, pruned) and universally visible invalidations after `after`
// in one RepeatableRead snapshot, preventing concurrent PruneOlderThan from
// skipping rows between reading state and listing events.
func (s *InvalidationStore) Poll(ctx context.Context, after feedhead.Cursor, limit int) (head, pruned feedhead.Cursor, events []Invalidation, err error) {
	ctx, cancel := context.WithTimeout(ctx, dbx.DefaultTimeout)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return feedhead.Cursor{}, feedhead.Cursor{}, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	head, pruned, err = queryInvalidationState(ctx, tx)
	if err != nil {
		return feedhead.Cursor{}, feedhead.Cursor{}, nil, err
	}
	if !after.IsZero() {
		if after.Timeline != head.Timeline || after.Compare(head) > 0 || (!pruned.IsZero() && after.Compare(pruned) < 0) {
			return head, pruned, nil, nil
		}
	}

	var rows pgx.Rows
	if after.IsZero() {
		rows, err = tx.Query(ctx, `
			SELECT txid::text, id, scope, target
			FROM admit_invalidations
			WHERE txid < pg_snapshot_xmin(pg_current_snapshot())
			ORDER BY txid ASC, id ASC
			LIMIT $1
		`, limit)
	} else {
		rows, err = tx.Query(ctx, `
			SELECT txid::text, id, scope, target
			FROM admit_invalidations
			WHERE txid < pg_snapshot_xmin(pg_current_snapshot())
			  AND (txid, id) > ($1::xid8, $2::bigint)
			ORDER BY txid ASC, id ASC
			LIMIT $3
		`, strconv.FormatUint(after.Xid, 10), after.Seq, limit)
	}
	if err != nil {
		return feedhead.Cursor{}, feedhead.Cursor{}, nil, err
	}
	events, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Invalidation, error) {
		var inv Invalidation
		var xidStr string
		var seq int64
		if err := r.Scan(&xidStr, &seq, &inv.Scope, &inv.Target); err != nil {
			return inv, err
		}
		xid, err := strconv.ParseUint(xidStr, 10, 64)
		if err != nil {
			return inv, fmt.Errorf("parse invalidation txid %q: %w", xidStr, err)
		}
		inv.Cursor = feedhead.Cursor{Timeline: head.Timeline, Xid: xid, Seq: seq}
		inv.ID = inv.Cursor.String()
		return inv, nil
	})
	if err != nil {
		return feedhead.Cursor{}, feedhead.Cursor{}, nil, err
	}
	return head, pruned, events, nil
}

// List returns universally visible invalidations after `after`, ascending, up to limit.
func (s *InvalidationStore) List(ctx context.Context, after feedhead.Cursor, limit int) ([]Invalidation, error) {
	_, _, evs, err := s.Poll(ctx, after, limit)
	return evs, err
}

// Prune deletes invalidation rows older than retention in bounded chunks and
// advances log_state.(pruned_xid, pruned_seq) atomically per chunk.
func (s *InvalidationStore) Prune(ctx context.Context) (int, error) {
	return s.PruneOlderThan(ctx, invalidationRetention)
}

func (s *InvalidationStore) PruneOlderThan(ctx context.Context, age time.Duration) (int, error) {
	total := 0
	for {
		n, err := s.pruneChunk(ctx, age, pruneChunkSize)
		total += n
		if err != nil || n < pruneChunkSize {
			return total, err
		}
	}
}

func (s *InvalidationStore) pruneChunk(ctx context.Context, age time.Duration, chunkSize int) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*dbx.DefaultTimeout)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var count int
	var maxXid *string
	var maxSeq *int64
	if err := tx.QueryRow(ctx, `
		WITH target AS (
			SELECT id, txid
			FROM admit_invalidations
			WHERE created_at < now() - make_interval(secs => $1)
			  AND txid < pg_snapshot_xmin(pg_current_snapshot())
			ORDER BY txid ASC, id ASC
			LIMIT $2
		),
		gone AS (
			DELETE FROM admit_invalidations a
			USING target t
			WHERE a.id = t.id
			RETURNING a.txid, a.id
		),
		top AS (
			SELECT txid::text AS max_xid, id AS max_seq
			FROM gone
			ORDER BY txid DESC, id DESC
			LIMIT 1
		)
		SELECT (SELECT count(*) FROM gone), (SELECT max_xid FROM top), (SELECT max_seq FROM top)
	`, age.Seconds(), chunkSize).Scan(&count, &maxXid, &maxSeq); err != nil {
		return 0, err
	}
	if maxXid != nil && maxSeq != nil {
		if _, err := tx.Exec(ctx, `
			UPDATE log_state
			SET pruned_xid = CASE
					WHEN ($1::xid8, $2::bigint) > (pruned_xid, pruned_seq) THEN $1::xid8
					ELSE pruned_xid
				END,
				pruned_seq = CASE
					WHEN ($1::xid8, $2::bigint) > (pruned_xid, pruned_seq) THEN $2::bigint
					ELSE pruned_seq
				END
			WHERE id = true
		`, *maxXid, *maxSeq); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return count, nil
}

// ConfigRevisionSource provides identity's current control-plane revision and
// notifies when it changes.
type ConfigRevisionSource interface {
	Revision() int64
	Changed() <-chan struct{}
}

type invalidationStoreIface interface {
	Head(ctx context.Context) (feedhead.Cursor, error)
	State(ctx context.Context) (head, pruned feedhead.Cursor, err error)
	Poll(ctx context.Context, after feedhead.Cursor, limit int) (head, pruned feedhead.Cursor, events []Invalidation, err error)
}

// InvalidationHandler serves GET /internal/admit-invalidations.
type InvalidationHandler struct {
	store  invalidationStoreIface
	config ConfigRevisionSource
	head   *feedhead.Head
	wait   time.Duration
}

func NewInvalidationHandler(store *InvalidationStore, config ConfigRevisionSource, wait time.Duration) *InvalidationHandler {
	head := feedhead.New()
	if store != nil && store.Pool() != nil {
		head.WithListen(store.Pool(), InvalidationsNotifyChannel)
	}
	return &InvalidationHandler{store: store, config: config, head: head, wait: wait}
}

// WithListen overrides the Postgres pool and LISTEN channel used by Follow.
func (h *InvalidationHandler) WithListen(pool *pgxpool.Pool, channel string) *InvalidationHandler {
	h.head.WithListen(pool, channel)
	return h
}

// Follow polls the visible invalidations head until ctx ends.
func (h *InvalidationHandler) Follow(ctx context.Context, interval time.Duration, log *slog.Logger) {
	h.head.Follow(ctx, h.store.Head, interval, log)
}

// Notify coalesces an immediate head refresh after a local invalidation commits.
func (h *InvalidationHandler) Notify() {
	h.head.Notify()
}

// Close releases all waiting long-poll readers immediately during shutdown.
func (h *InvalidationHandler) Close() {
	h.head.Close()
}

type InvalidationResponse struct {
	Head           string         `json:"head"`
	ConfigRevision int64          `json:"config_revision"`
	Reset          bool           `json:"reset"`
	Events         []Invalidation `json:"events"`
}

func (h *InvalidationHandler) List(c fiber.Ctx) error {
	ctx := c.Context()
	args := c.Request().URI().QueryArgs()

	hasAfter := args.Has("after")
	var after feedhead.Cursor
	if hasAfter {
		raw := strings.TrimSpace(string(args.Peek("after")))
		cur, err := feedhead.ParseCursor(raw)
		if err != nil {
			return errors.FieldError("after", "after must be a valid opaque cursor returned by a previous invalidations response.")
		}
		after = cur
	}

	hasConfigRev := args.Has("config_revision")
	var clientConfigRev int64
	if hasConfigRev {
		n, ok := parseNonNegInt(strings.TrimSpace(string(args.Peek("config_revision"))))
		if !ok {
			return errors.FieldError("config_revision", "config_revision must be a non-negative integer.")
		}
		clientConfigRev = n
	}

	limit := defaultInvalidLimit
	if args.Has("limit") {
		n, err := strconv.Atoi(strings.TrimSpace(string(args.Peek("limit"))))
		if err != nil || n < 1 {
			return errors.FieldError("limit", "limit must be a positive integer.")
		}
		limit = min(n, maxInvalidLimit)
	}

	currentRev := int64(0)
	if h.config != nil {
		currentRev = h.config.Revision()
	}

	// Without after: immediate initial sync returning current visible head & config_revision.
	if !hasAfter {
		epoch := h.head.AdvanceEpoch()
		head, _, err := h.store.State(ctx)
		if err != nil {
			return httpx.MapDB(ctx, err, "failed to read invalidations head", httpx.DBErr{})
		}
		h.head.SyncIfEpoch(head, epoch)
		c.Set("Cache-Control", "no-store")
		return c.JSON(InvalidationResponse{
			Head:           head.String(),
			ConfigRevision: currentRev,
			Reset:          false,
			Events:         []Invalidation{},
		})
	}

	wait, cancel := context.WithTimeout(ctx, h.wait)
	defer cancel()
	for {
		var revChanged <-chan struct{}
		if h.config != nil {
			revChanged = h.config.Changed()
			currentRev = h.config.Revision()
		}
		epoch := h.head.AdvanceEpoch()
		head, pruned, events, err := h.store.Poll(ctx, after, limit)
		if err != nil {
			return httpx.MapDB(ctx, err, "failed to read invalidations", httpx.DBErr{})
		}
		h.head.SyncIfEpoch(head, epoch)

		// Signal full cache reset on timeline mismatch (PITR / DB reset), cursor ahead, or cursor behind pruned window.
		if after.Timeline != head.Timeline || after.Compare(head) > 0 || (!pruned.IsZero() && after.Compare(pruned) < 0) {
			c.Set("Cache-Control", "no-store")
			return c.JSON(InvalidationResponse{
				Head:           head.String(),
				ConfigRevision: currentRev,
				Reset:          true,
				Events:         []Invalidation{},
			})
		}
		if len(events) > 0 || (hasConfigRev && currentRev > clientConfigRev) {
			if events == nil {
				events = []Invalidation{}
			}
			c.Set("Cache-Control", "no-store")
			return c.JSON(InvalidationResponse{
				Head:           head.String(),
				ConfigRevision: currentRev,
				Reset:          false,
				Events:         events,
			})
		}
		if !h.head.WaitPastWith(wait, head, revChanged) {
			return c.SendStatus(fiber.StatusNoContent)
		}
	}
}

func parseNonNegInt(v string) (int64, bool) {
	if v == "0" {
		return 0, true
	}
	if v == "" || v[0] < '1' || v[0] > '9' {
		return 0, false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil
}
