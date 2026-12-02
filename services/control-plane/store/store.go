package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/plat5/pkg/config"
)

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

// RevisionActor is the cryptographically verified caller stored with a revision.
type RevisionActor struct {
	Type       string `json:"type"`
	Issuer     string `json:"issuer,omitempty"`
	IssuerName string `json:"issuer_name,omitempty"`
	Subject    string `json:"subject,omitempty"`
}

// ChangeMetadata is optional caller-supplied context stored alongside a revision.
type ChangeMetadata struct {
	Reason string `json:"reason,omitempty"`
	Ref    string `json:"ref,omitempty"`
}

func (m ChangeMetadata) IsEmpty() bool {
	return m.Reason == "" && m.Ref == ""
}

// Revision is one stored config revision.
type Revision struct {
	Revision  int64           `json:"revision"`
	Config    json.RawMessage `json:"config,omitempty"`
	Summary   json.RawMessage `json:"summary"`
	RequestID string          `json:"request_id"`
	CreatedAt time.Time       `json:"created_at"`
	Actor     *RevisionActor  `json:"actor"`
	Metadata  *ChangeMetadata `json:"metadata,omitempty"`
}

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

// Locked holds an open transaction with FOR UPDATE lock on config_head.
type Locked struct {
	tx       pgx.Tx
	Revision int64
}

// Rollback aborts the locked transaction if not committed.
func (l *Locked) Rollback(ctx context.Context) {
	if l != nil && l.tx != nil {
		_ = l.tx.Rollback(ctx)
		l.tx = nil
	}
}

// Store persists control-plane revisions and reader replica status in Postgres.
type Store struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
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

// CurrentBody returns the head revision and raw JSON body for one feed, or (0, nil, nil) before first apply.
func (s *Store) CurrentBody(ctx context.Context, reader Reader) (int64, map[string]any, error) {
	col, err := reader.column()
	if err != nil {
		return 0, nil, err
	}
	var rev int64
	var raw []byte
	err = s.pool.QueryRow(ctx, fmt.Sprintf(`
		SELECT r.revision, r.%s
		FROM config_head h
		JOIN config_revisions r ON r.revision = h.revision
	`, col)).Scan(&rev, &raw)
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
	return rev, body, nil
}

// Lock acquires FOR UPDATE on config_head for serializing revision writes.
func (s *Store) Lock(ctx context.Context) (*Locked, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	var rev int64
	if err := tx.QueryRow(ctx, `SELECT revision FROM config_head FOR UPDATE`).Scan(&rev); err != nil {
		_ = tx.Rollback(ctx)
		return nil, err
	}
	return &Locked{tx: tx, Revision: rev}, nil
}

// Write inserts the next revision and advances config_head atomically.
func (s *Store) Write(
	ctx context.Context,
	locked *Locked,
	sourceConfig any,
	served *config.Served,
	summary config.Summary,
	requestID string,
	actor *RevisionActor,
	metadata *ChangeMetadata,
) (int64, error) {
	defer locked.Rollback(ctx)

	cfgBytes, err := json.Marshal(sourceConfig)
	if err != nil {
		return 0, err
	}
	gwBytes, err := json.Marshal(served.Gateway)
	if err != nil {
		return 0, err
	}
	idBytes, err := json.Marshal(served.Identity)
	if err != nil {
		return 0, err
	}
	svcBytes, err := json.Marshal(served.Services)
	if err != nil {
		return 0, err
	}
	sumBytes, err := json.Marshal(summary)
	if err != nil {
		return 0, err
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

	next := locked.Revision + 1
	if _, err := locked.tx.Exec(ctx, `
		INSERT INTO config_revisions (
			revision, config, gateway, identity, services, summary, request_id,
			actor_type, actor_issuer, actor_issuer_name, actor_subject,
			change_reason, change_ref
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`, next, cfgBytes, gwBytes, idBytes, svcBytes, sumBytes, requestID,
		actorType, issuer, issuerName, subject, reason, ref); err != nil {
		return 0, err
	}
	if _, err := locked.tx.Exec(ctx, `UPDATE config_head SET revision = $1`, next); err != nil {
		return 0, err
	}
	if err := locked.tx.Commit(ctx); err != nil {
		return 0, err
	}
	locked.tx = nil
	return next, nil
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
