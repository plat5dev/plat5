package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/internal/svc/feedhead"
	"github.com/plat5dev/plat5/pkg/config"
	"github.com/plat5dev/plat5/pkg/config/plan"
)

// ConfigHeadNotifyChannel is the Postgres LISTEN/NOTIFY channel announced after
// ApplyRevision commits so peer control-plane replicas wake immediately.
const ConfigHeadNotifyChannel = "plat5_config_head"

// Reader identifies which internal feed is being read or reporting status.
type Reader string

const (
	ReaderGateway  Reader = "gateway"
	ReaderIdentity Reader = "identity"
	ReaderServices Reader = "services"
)

func (r Reader) column() (string, error) {
	switch r {
	case ReaderGateway:
		return "gateway", nil
	case ReaderIdentity:
		return "identity", nil
	case ReaderServices:
		return "services", nil
	default:
		return "", fmt.Errorf("unknown reader %q", r)
	}
}

// Type aliases unifying control-plane DTOs with pkg/config/plan.
type (
	RevisionActor  = plan.RevisionActor
	ChangeMetadata = plan.ChangeMetadata
	Revision       = plan.Revision
)

// Report is one reader replica's latest poll report.
type Report struct {
	Replica string
	Loaded  int64
	Refused *int64
	Reason  *string
}

// Replica is a stored replica status row.
type Replica struct {
	Report Report
	SeenAt time.Time
}

type cachedFeed struct {
	revision int64
	payload  []byte
}

// Store persists control-plane revisions and reader replica status in Postgres.
type Store struct {
	pool *pgxpool.Pool

	cacheMu   sync.RWMutex
	feedCache map[Reader]cachedFeed
}

func New(pool *pgxpool.Pool) *Store {
	return &Store{
		pool:      pool,
		feedCache: make(map[Reader]cachedFeed, 3),
	}
}

func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *Store) Head(ctx context.Context) (int64, error) {
	var rev int64
	err := s.pool.QueryRow(ctx, `SELECT revision FROM config_head`).Scan(&rev)
	return rev, err
}

func buildActor(actorType, issuer, issuerName, subject *string) *RevisionActor {
	if actorType == nil {
		return nil
	}
	a := &RevisionActor{Type: *actorType}
	if issuer != nil {
		a.Issuer = *issuer
	}
	if issuerName != nil {
		a.IssuerName = *issuerName
	}
	if subject != nil {
		a.Subject = *subject
	}
	return a
}

func buildMetadata(reason, ref *string) *ChangeMetadata {
	var m ChangeMetadata
	if reason != nil {
		m.Reason = *reason
	}
	if ref != nil {
		m.Ref = *ref
	}
	if m.IsEmpty() {
		return nil
	}
	return &m
}

// Current returns the head revision and its source config, or nil before the first apply.
func (s *Store) Current(ctx context.Context) (*Revision, error) {
	var r Revision
	var actorType, issuer, issuerName, subject, reason, ref *string
	err := s.pool.QueryRow(ctx, `
		SELECT r.revision, r.config, r.summary, r.request_id, r.created_at,
		       r.actor_type, r.actor_issuer, r.actor_issuer_name, r.actor_subject,
		       r.change_reason, r.change_ref
		FROM config_head h
		JOIN config_revisions r ON r.revision = h.revision
	`).Scan(&r.Revision, &r.Config, &r.Summary, &r.RequestID, &r.CreatedAt,
		&actorType, &issuer, &issuerName, &subject, &reason, &ref)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Actor = buildActor(actorType, issuer, issuerName, subject)
	r.Metadata = buildMetadata(reason, ref)
	return &r, nil
}

// Served returns the head revision number and its stored served bodies (nil before first apply).
func (s *Store) Served(ctx context.Context) (int64, *config.Served, error) {
	var rev int64
	var gw, id, svcs []byte
	err := s.pool.QueryRow(ctx, `
		SELECT h.revision, r.gateway, r.identity, r.services
		FROM config_head h
		LEFT JOIN config_revisions r ON r.revision = h.revision
	`).Scan(&rev, &gw, &id, &svcs)
	if err != nil {
		return 0, nil, err
	}
	if len(gw) == 0 || len(id) == 0 {
		return rev, nil, nil
	}
	served, err := config.UnmarshalServed(gw, id, svcs)
	if err != nil {
		return 0, nil, err
	}
	return rev, served, nil
}

// CurrentFeedBytes returns the head revision and pre-encoded canonical JSON bytes
// (with `"revision"` attached) for reader, caching immutable `(reader, revision)`
// payloads in memory so concurrent readers do not re-fetch or re-marshal JSON.
func (s *Store) CurrentFeedBytes(ctx context.Context, reader Reader) (int64, []byte, error) {
	col, err := reader.column()
	if err != nil {
		return 0, nil, err
	}
	rev, err := s.Head(ctx)
	if err != nil {
		return 0, nil, err
	}
	if rev == 0 {
		return 0, nil, nil
	}
	s.cacheMu.RLock()
	if cached, ok := s.feedCache[reader]; ok && cached.revision == rev && len(cached.payload) > 0 {
		s.cacheMu.RUnlock()
		return rev, cached.payload, nil
	}
	s.cacheMu.RUnlock()

	var raw []byte
	err = s.pool.QueryRow(ctx, fmt.Sprintf(`SELECT %s FROM config_revisions WHERE revision = $1`, col), rev).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return 0, nil, err
	}
	encoded, err := json.Marshal(config.FeedBody(rev, body))
	if err != nil {
		return 0, nil, err
	}
	s.cacheMu.Lock()
	s.feedCache[reader] = cachedFeed{revision: rev, payload: encoded}
	s.cacheMu.Unlock()
	return rev, encoded, nil
}

// ApplyRevision acquires FOR UPDATE on config_head, checks that head equals
// expectRev, inserts the next revision, and advances config_head atomically.
// Transactions are completely scoped inside ApplyRevision (no leaked open txs).
// If head != expectRev, returns (0, actualRev, true, nil).
func (s *Store) ApplyRevision(
	ctx context.Context,
	expectRev int64,
	sourceConfig any,
	served *config.Served,
	summary plan.Summary,
	requestID string,
	actor *RevisionActor,
	metadata *ChangeMetadata,
) (newRev int64, actualRev int64, stale bool, err error) {
	cfgBytes, err := json.Marshal(sourceConfig)
	if err != nil {
		return 0, 0, false, err
	}
	gwBytes, err := json.Marshal(served.Gateway)
	if err != nil {
		return 0, 0, false, err
	}
	idBytes, err := json.Marshal(served.Identity)
	if err != nil {
		return 0, 0, false, err
	}
	svcBytes, err := json.Marshal(served.Services)
	if err != nil {
		return 0, 0, false, err
	}
	sumBytes, err := json.Marshal(summary)
	if err != nil {
		return 0, 0, false, err
	}

	var actorType, issuer, issuerName, subject *string
	if actor != nil {
		actorType = &actor.Type
		if actor.Issuer != "" {
			issuer = &actor.Issuer
		}
		if actor.IssuerName != "" {
			issuerName = &actor.IssuerName
		}
		if actor.Subject != "" {
			subject = &actor.Subject
		}
	}
	var reason, ref *string
	if metadata != nil {
		if metadata.Reason != "" {
			reason = &metadata.Reason
		}
		if metadata.Ref != "" {
			ref = &metadata.Ref
		}
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var head int64
	if err := tx.QueryRow(ctx, `SELECT revision FROM config_head FOR UPDATE`).Scan(&head); err != nil {
		return 0, 0, false, err
	}
	if head != expectRev {
		return 0, head, true, nil
	}

	next := head + 1
	if _, err := tx.Exec(ctx, `
		INSERT INTO config_revisions (
			revision, config, gateway, identity, services, summary, request_id,
			actor_type, actor_issuer, actor_issuer_name, actor_subject,
			change_reason, change_ref
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`, next, cfgBytes, gwBytes, idBytes, svcBytes, sumBytes, requestID,
		actorType, issuer, issuerName, subject, reason, ref); err != nil {
		return 0, 0, false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE config_head SET revision = $1`, next); err != nil {
		return 0, 0, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, 0, false, err
	}

	// Pre-warm immutable feed caches for the newly committed revision.
	s.warmFeedCache(next, served)
	// Best-effort cross-replica wakeup (non-fatal; peer replicas still poll every 1s).
	_ = feedhead.PGNotify(ctx, s.pool, ConfigHeadNotifyChannel, strconv.FormatInt(next, 10))
	return next, next, false, nil
}

func (s *Store) warmFeedCache(rev int64, served *config.Served) {
	if served == nil {
		return
	}
	entries := map[Reader]map[string]any{
		ReaderGateway:  served.Gateway,
		ReaderIdentity: served.Identity,
		ReaderServices: served.Services,
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	for reader, body := range entries {
		if encoded, err := json.Marshal(config.FeedBody(rev, body)); err == nil {
			s.feedCache[reader] = cachedFeed{revision: rev, payload: encoded}
		}
	}
}

// Revisions lists revision history newest-first with cursor pagination.
func (s *Store) Revisions(ctx context.Context, limit int64, startingAfter *int64) ([]Revision, bool, error) {
	fetch := limit + 1
	var rows pgx.Rows
	var err error
	if startingAfter != nil {
		rows, err = s.pool.Query(ctx, `
			SELECT revision, summary, request_id, created_at,
			       actor_type, actor_issuer, actor_issuer_name, actor_subject,
			       change_reason, change_ref
			FROM config_revisions
			WHERE revision < $1
			ORDER BY revision DESC
			LIMIT $2
		`, *startingAfter, fetch)
	} else {
		rows, err = s.pool.Query(ctx, `
			SELECT revision, summary, request_id, created_at,
			       actor_type, actor_issuer, actor_issuer_name, actor_subject,
			       change_reason, change_ref
			FROM config_revisions
			ORDER BY revision DESC
			LIMIT $1
		`, fetch)
	}
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	var out []Revision
	for rows.Next() {
		var r Revision
		var actorType, issuer, issuerName, subject, reason, ref *string
		if err := rows.Scan(&r.Revision, &r.Summary, &r.RequestID, &r.CreatedAt,
			&actorType, &issuer, &issuerName, &subject, &reason, &ref); err != nil {
			return nil, false, err
		}
		r.Actor = buildActor(actorType, issuer, issuerName, subject)
		r.Metadata = buildMetadata(reason, ref)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := int64(len(out)) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// RevisionByID returns one revision including its full source config, or nil if not found.
func (s *Store) RevisionByID(ctx context.Context, rev int64) (*Revision, error) {
	r := Revision{Revision: rev}
	var actorType, issuer, issuerName, subject, reason, ref *string
	err := s.pool.QueryRow(ctx, `
		SELECT config, summary, request_id, created_at,
		       actor_type, actor_issuer, actor_issuer_name, actor_subject,
		       change_reason, change_ref
		FROM config_revisions WHERE revision = $1
	`, rev).Scan(&r.Config, &r.Summary, &r.RequestID, &r.CreatedAt,
		&actorType, &issuer, &issuerName, &subject, &reason, &ref)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Actor = buildActor(actorType, issuer, issuerName, subject)
	r.Metadata = buildMetadata(reason, ref)
	return &r, nil
}

// ReportReplica upserts a gateway or identity replica's latest poll report.
func (s *Store) ReportReplica(ctx context.Context, reader Reader, rep Report) error {
	if reader != ReaderGateway && reader != ReaderIdentity {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO reader_replicas (reader, replica, loaded, refused, reason, seen_at)
		VALUES ($1, $2, $3, $4, $5, now())
		ON CONFLICT (reader, replica) DO UPDATE
		SET loaded = $3, refused = $4, reason = $5, seen_at = now()
	`, string(reader), rep.Replica, rep.Loaded, rep.Refused, rep.Reason)
	return err
}

// Replicas returns replicas of reader seen within withinSecs seconds, ordered by replica ID.
func (s *Store) Replicas(ctx context.Context, reader Reader, withinSecs int64) ([]Replica, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT replica, loaded, refused, reason, seen_at
		FROM reader_replicas
		WHERE reader = $1 AND seen_at > now() - make_interval(secs => $2)
		ORDER BY replica
	`, string(reader), float64(withinSecs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Replica
	for rows.Next() {
		var rep Replica
		if err := rows.Scan(&rep.Report.Replica, &rep.Report.Loaded, &rep.Report.Refused, &rep.Report.Reason, &rep.SeenAt); err != nil {
			return nil, err
		}
		out = append(out, rep)
	}
	return out, rows.Err()
}

// PruneStaleReplicas deletes replica reports older than 1 hour.
func (s *Store) PruneStaleReplicas(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM reader_replicas WHERE seen_at < now() - interval '1 hour'`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
