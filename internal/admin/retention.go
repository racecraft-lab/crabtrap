package admin

import (
	"context"
	"log/slog"
	"time"
)

const (
	auditRetention = 7 * 24 * time.Hour
	retentionSweep = 15 * time.Minute
)

// RunAuditRetention sweeps at startup and every 15 minutes until ctx is canceled.
func RunAuditRetention(ctx context.Context, reader *PGAuditReader, now func() time.Time) {
	ticker := time.NewTicker(retentionSweep)
	defer ticker.Stop()

	for ctx.Err() == nil {
		// Allow for the time until the next sweep when choosing the cutoff.
		cutoff := now().Add(-(auditRetention - retentionSweep))
		deleted, err := reader.DeleteOlderThan(ctx, cutoff)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("audit retention sweep failed", "error", err)
		} else {
			slog.Info("audit retention sweep complete", "deleted_rows", deleted)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
