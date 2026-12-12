package appenv

import (
	"context"
	"strings"
	"testing"
)

// TestReplicaDSN (Stage 7): the replica is the primary's connection with
// another host, or nothing.
func TestReplicaDSN(t *testing.T) {
	ctx := context.Background()
	t.Setenv("PQR_DATABASE_URL", "")
	t.Setenv("PQR_REPLICA_DATABASE_URL", "")
	t.Setenv("PQR_DB_USER", "pqr_app")
	t.Setenv("PQR_DB_PASSWORD", "p@ss/word")
	t.Setenv("PQR_DB_HOST", "primary.db.internal")
	t.Setenv("PQR_DB_NAME", "pqr")
	t.Setenv("PQR_DB_SSLROOTCERT", "")
	t.Setenv("PQR_DB_REPLICA_HOST", "")
	if d, err := ReplicaDSN(ctx, nil); err != nil || d != "" {
		t.Errorf("no replica: %q %v", d, err)
	}
	t.Setenv("PQR_DB_REPLICA_HOST", "replica.db.internal")
	d, err := ReplicaDSN(ctx, nil)
	if err != nil || !strings.HasPrefix(d, "postgres://pqr_app:p%40ss%2Fword@replica.db.internal:5432/pqr?") {
		t.Errorf("replica: %q %v", d, err)
	}
	t.Setenv("PQR_DB_REPLICA_HOST", "replica.db.internal:6432")
	if _, err := ReplicaDSN(ctx, nil); err == nil {
		t.Error("a host with a port")
	}
	t.Setenv("PQR_REPLICA_DATABASE_URL", "postgres://local/pqr")
	if d, _ := ReplicaDSN(ctx, nil); d != "postgres://local/pqr" {
		t.Errorf("override: %q", d)
	}
}
