package db

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestDetachPartitionSQLHandlesPendingFinalize(t *testing.T) {
	quoted := pgx.Identifier{"audit"}.Sanitize()
	month := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	normal := pruneCandidate{
		name:          "audit_events_y2025m01",
		table:         "audit_events",
		month:         month,
		attached:      true,
		detachPending: false,
	}
	wantNormal := `ALTER TABLE "audit"."audit_events" DETACH PARTITION "audit"."audit_events_y2025m01" CONCURRENTLY`
	if got := detachPartitionSQL(quoted, normal); got != wantNormal {
		t.Fatalf("normal detach SQL = %q, want %q", got, wantNormal)
	}

	pending := pruneCandidate{
		name:          "audit_events_y2025m01",
		table:         "audit_events",
		month:         month,
		attached:      true,
		detachPending: true,
	}
	wantPending := `ALTER TABLE "audit"."audit_events" DETACH PARTITION "audit"."audit_events_y2025m01" FINALIZE`
	if got := detachPartitionSQL(quoted, pending); got != wantPending {
		t.Fatalf("pending detach SQL = %q, want %q", got, wantPending)
	}
}

func TestCleanupLeftoverIndexQueryUsesLeastOfPrunedThroughAndCutoff(t *testing.T) {
	q := cleanupLeftoverIndexQuery(pgx.Identifier{"audit"}.Sanitize())
	for _, want := range []string{
		"LEAST(s.pruned_through, $1::timestamptz)",
		"s.pruned_through IS NOT NULL",
		"WHERE occurred_at < LEAST(s.pruned_through, $1::timestamptz)",
	} {
		if !strings.Contains(q, want) {
			t.Fatalf("cleanupLeftoverIndexQuery missing %q:\n%s", want, q)
		}
	}
	if strings.Contains(q, "s.pruned_through >= $1") {
		t.Fatalf("cleanupLeftoverIndexQuery must not skip when pruned_through < cutoff:\n%s", q)
	}
}
