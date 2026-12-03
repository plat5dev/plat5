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
	if !id.Valid(userID) {
		return nil, op.Expected("not found", ErrNotFound)
	}

	w, err := s.begin(ctx)
	if err != nil {
		return nil, op.Fail(err)
	}
	defer w.rollback(ctx)

	// Lock order: userLockSpace before principals row lock (matches FirstSignIn).
	if _, err := w.tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2 || ' ' || $3))`, userLockSpace, issuer, subject); err != nil {
		return nil, op.Fail(err)
	}
	u, err := scanUser(w.tx.QueryRow(ctx, userSelect+`user_id = $1 FOR SHARE`, userID))
	if dbx.IsNoRows(err) {
		return nil, op.Expected("not found", ErrNotFound)
	}
	if err != nil {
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
		if dbx.IsForeignKeyViolation(err) {
			return nil, op.Expected("not found", ErrNotFound)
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

// DeleteIdPLink removes one IdP link from userID. Refuses deleting the user's
// sole remaining link with 409 LAST_IDP_LINK, and invalidates both the user
// and all active memberships so cached kind-route gateway sessions drop.
func (s *Store) DeleteIdPLink(ctx context.Context, userID, linkID string) (*IdPLink, error) {
	ctx, cancel, op := dbx.BeginTimeout(ctx, s.tracer, "delete_idp_link", dbx.DefaultTimeout)
	defer cancel()
	defer op.End()

	if !id.Valid(userID) {
		return nil, op.Expected("not found", ErrNotFound)
	}

	w, err := s.begin(ctx)
	if err != nil {
		return nil, op.Fail(err)
	}
	defer w.rollback(ctx)

	u, err := scanUser(w.tx.QueryRow(ctx, userSelect+`user_id = $1 FOR UPDATE`, userID))
	if dbx.IsNoRows(err) {
		return nil, op.Expected("not found", ErrNotFound)
	}
	if err != nil {
		return nil, op.Fail(err)
	}
	if !id.Valid(linkID) {
		op.OK("unchanged")
		return nil, nil
	}

	var totalLinks int
	var hasTarget bool
	if err := w.tx.QueryRow(ctx, `
		SELECT count(*), COALESCE(bool_or(id = $2), false)
		FROM idp_links
		WHERE principal_id = $1
	`, u.principalID, linkID).Scan(&totalLinks, &hasTarget); err != nil {
		return nil, op.Fail(err)
	}
	if !hasTarget {
		op.OK("unchanged")
		return nil, nil
	}
	if totalLinks <= 1 {
		return nil, op.Expected("last idp link", errors.LastIdPLinkError())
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
	mRows, err := w.tx.Query(ctx, `SELECT id FROM members WHERE principal_id = $1 AND removed_at IS NULL`, u.principalID)
	if err != nil {
		return nil, op.Fail(err)
	}
	memberIDs, err := pgx.CollectRows(mRows, pgx.RowTo[string])
	if err != nil {
		return nil, op.Fail(err)
	}
	for _, mid := range memberIDs {
		w.invalidate(lifecycle.InvalidateMember(mid))
	}

	if err := w.commit(ctx); err != nil {
		return nil, op.Fail(err)
	}
	op.OK("deleted")
	return &link, nil
}
