package members

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/internal/dbx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/lifecycle"
)

const maxIdPFieldLen = 512

// IdPLink maps one trusted IdP (issuer, subject) pair to a Plat5 user.
type IdPLink struct {
	ID        string
	Issuer    string
	Subject   string
	CreatedAt time.Time
}

// ListIdPLinks returns every IdP link attached to userID, oldest first.
func (s *Store) ListIdPLinks(ctx context.Context, userID string) ([]*IdPLink, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "list_idp_links", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	u, err := s.user(ctx, s.pool, userID)
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, issuer, subject, created_at
		FROM idp_links
		WHERE principal_id = $1
		ORDER BY id ASC
	`, u.principalID)
	if err != nil {
		return nil, op.Fail(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*IdPLink, error) {
		var l IdPLink
		err := r.Scan(&l.ID, &l.Issuer, &l.Subject, &l.CreatedAt)
		return &l, err
	})
	if err != nil {
		return nil, op.Fail(err)
	}
	op.OK("ok")
	return out, nil
}

// AddIdPLink attaches an additional (issuer, subject) pair to userID.
func (s *Store) AddIdPLink(ctx context.Context, userID, issuer, subject string) (*IdPLink, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "add_idp_link", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	issuer = strings.TrimSpace(issuer)
	subject = strings.TrimSpace(subject)
	if issuer == "" || utf8.RuneCountInString(issuer) > maxIdPFieldLen {
		return nil, op.Expected("invalid", errors.FieldError("issuer", "Issuer is required."))
	}
	if subject == "" || utf8.RuneCountInString(subject) > maxIdPFieldLen {
		return nil, op.Expected("invalid", errors.FieldError("subject", "Subject is required."))
	}

	w, err := s.begin(ctx)
	if err != nil {
		return nil, op.Fail(err)
	}
	defer w.rollback(ctx)

	u, err := s.user(ctx, w.tx, userID)
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	if _, err := w.tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2 || ' ' || $3))`, userLockSpace, issuer, subject); err != nil {
		return nil, op.Fail(err)
	}
	link := &IdPLink{
		ID:        id.New(),
		Issuer:    issuer,
		Subject:   subject,
		CreatedAt: s.now().UTC(),
	}
	if _, err := w.tx.Exec(ctx, `
		INSERT INTO idp_links (id, issuer, subject, principal_id, created_at)
		VALUES ($1, $2, $3, $4, $5)
	`, link.ID, link.Issuer, link.Subject, u.principalID, link.CreatedAt); err != nil {
		if dbx.IsUniqueViolation(err) {
			return nil, op.Expected("conflict", errors.ConflictError("That IdP identity is already linked.", "subject", subject))
		}
		return nil, op.Fail(err)
	}
	w.invalidate(lifecycle.InvalidateUser(u.ID))
	if err := w.commit(ctx); err != nil {
		return nil, op.Fail(err)
	}
	op.OK("created")
	return link, nil
}

// DeleteIdPLink removes one IdP link from userID. Deleting a link that is
// already absent returns (nil, nil) when the user exists.
func (s *Store) DeleteIdPLink(ctx context.Context, userID, linkID string) (*IdPLink, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "delete_idp_link", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	w, err := s.begin(ctx)
	if err != nil {
		return nil, op.Fail(err)
	}
	defer w.rollback(ctx)

	u, err := s.user(ctx, w.tx, userID)
	if err != nil {
		return nil, op.Reject(err, ErrNotFound)
	}
	if !id.Valid(linkID) {
		op.OK("unchanged")
		return nil, nil
	}
	var link IdPLink
	err = w.tx.QueryRow(ctx, `
		DELETE FROM idp_links
		WHERE id = $1 AND principal_id = $2
		RETURNING id, issuer, subject, created_at
	`, linkID, u.principalID).Scan(&link.ID, &link.Issuer, &link.Subject, &link.CreatedAt)
	if dbx.IsNoRows(err) {
		op.OK("unchanged")
		return nil, nil
	}
	if err != nil {
		return nil, op.Fail(err)
	}
	w.invalidate(lifecycle.InvalidateUser(u.ID))
	if err := w.commit(ctx); err != nil {
		return nil, op.Fail(err)
	}
	op.OK("deleted")
	return &link, nil
}
