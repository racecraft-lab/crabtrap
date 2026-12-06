package admin

import (
	"context"
	"testing"
	"time"

	"github.com/brexhq/CrabTrap/internal/db"
	"github.com/brexhq/CrabTrap/internal/eval"
	"github.com/brexhq/CrabTrap/internal/llmpolicy"
	"github.com/brexhq/CrabTrap/pkg/types"
)

func seedRetentionEntry(t *testing.T, timestamp time.Time) string {
	t.Helper()
	requestID := db.NewID("req")
	NewPGAuditReader(testPool).Add(types.AuditEntry{Timestamp: timestamp, RequestID: requestID})
	var id string
	if err := testPool.QueryRow(t.Context(), `SELECT id FROM audit_log WHERE request_id = $1`, requestID).Scan(&id); err != nil {
		t.Fatalf("find seeded retention fixture: %v", err)
	}
	return id
}

func retentionEntryExists(t *testing.T, ctx context.Context, id string) bool {
	t.Helper()
	var exists bool
	if err := testPool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_log WHERE id = $1)`, id).Scan(&exists); err != nil {
		t.Fatalf("find retention fixture: %v", err)
	}
	return exists
}

func TestDeleteOlderThan(t *testing.T) {
	truncateTables(t)
	reader := NewPGAuditReader(testPool)
	cutoff := time.Date(2025, time.January, 8, 0, 0, 0, 0, time.UTC)
	old := seedRetentionEntry(t, cutoff.Add(-time.Minute))
	edge := seedRetentionEntry(t, cutoff)
	recent := seedRetentionEntry(t, cutoff.Add(time.Minute))

	deleted, err := reader.DeleteOlderThan(t.Context(), cutoff)
	if err != nil || deleted != 1 {
		t.Fatalf("DeleteOlderThan returned count %d, error %v", deleted, err)
	}
	if retentionEntryExists(t, t.Context(), old) {
		t.Error("row before cutoff survived")
	}
	if !retentionEntryExists(t, t.Context(), edge) || !retentionEntryExists(t, t.Context(), recent) {
		t.Error("row at or after cutoff was deleted")
	}
}

func TestDeleteOlderThanWithLabelAndEval(t *testing.T) {
	truncateTables(t)
	reader := NewPGAuditReader(testPool)
	cutoff := time.Date(2025, time.January, 8, 0, 0, 0, 0, time.UTC)
	old := seedRetentionEntry(t, cutoff.Add(-time.Minute))
	recent := seedRetentionEntry(t, cutoff.Add(time.Minute))

	policy, err := llmpolicy.NewPGStore(testPool).Create("retention-policy", "", "", "", "", "", nil)
	if err != nil {
		t.Fatalf("create retention test policy: %v", err)
	}
	store := eval.NewPGStore(testPool)
	run, err := store.CreateRun(policy.ID)
	if err != nil {
		t.Fatalf("create eval run: %v", err)
	}
	for _, id := range []string{old, recent} {
		if err := store.UpsertLabel(eval.AuditLabel{EntryID: id, Decision: "ALLOW"}); err != nil {
			t.Fatalf("create audit label: %v", err)
		}
		if err := store.AddResult(eval.EvalResult{RunID: run.ID, EntryID: id, ReplayDecision: "ALLOW", ReplayedAt: cutoff}); err != nil {
			t.Fatalf("create eval result: %v", err)
		}
	}

	deleted, err := reader.DeleteOlderThan(t.Context(), cutoff)
	if err != nil || deleted != 1 {
		t.Fatalf("delete audit row with dependents returned count %d, error %v", deleted, err)
	}
	if got, err := store.GetLabel(old); err != nil || got != nil {
		t.Fatalf("expired audit label survived or lookup failed: %v", err)
	}
	if got, err := store.GetLabel(recent); err != nil || got == nil {
		t.Fatalf("recent audit label was deleted or lookup failed: %v", err)
	}
	results, total, err := store.ListResults(run.ID, eval.ResultFilter{}, 10, 0)
	if err != nil || total != 1 || len(results) != 1 || results[0].EntryID != recent {
		t.Fatalf("expected only the recent eval result, got %d result(s), error %v", total, err)
	}
}

func TestRunAuditRetentionSweepsAtStart(t *testing.T) {
	truncateTables(t)
	reader := NewPGAuditReader(testPool)
	now := time.Date(2025, time.January, 8, 0, 0, 0, 0, time.UTC)
	// A row under seven days old can still expire before the next sweep.
	old := seedRetentionEntry(t, now.Add(-7*24*time.Hour+time.Minute))
	recent := seedRetentionEntry(t, now.Add(-7*24*time.Hour+16*time.Minute))

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunAuditRetention(ctx, reader, func() time.Time { return now })
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("retention loop did not stop on cancellation")
		}
	}()

	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for retentionEntryExists(t, ctx, old) {
		select {
		case <-ctx.Done():
			t.Fatal("startup sweep did not delete the expired audit row")
		case <-poll.C:
		}
	}
	if !retentionEntryExists(t, ctx, recent) {
		t.Error("startup sweep deleted a row newer than its cutoff")
	}
}
