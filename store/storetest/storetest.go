// Package storetest gives tests a fresh, migrated database.
//
// Tests that need PostgreSQL call New. It reads PQR_TEST_DATABASE_URL (a
// connection string to a server where it may create databases); if that is
// unset the test is skipped, unless PQR_REQUIRE_DATABASE is set, as it is in
// CI, in which case the test fails.
package storetest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/store"
)

var dbnameRE = regexp.MustCompile(`dbname=\S+`)

// New creates a database for this test, migrates it, and drops it afterwards.
func New(t testing.TB) *sql.DB {
	t.Helper()
	db := NewEmpty(t)
	ctx := context.Background()
	if _, err := store.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	// Observations are partitioned by day, seven days ahead (Stage 7).
	// Tests whose clocks run years ahead write observations far beyond
	// that, so a test database also has one partition for everything after
	// the days the migration created. Production has none: a row for a day
	// without its partition fails there. The partition tests drop it.
	if _, err := db.ExecContext(ctx, `DO $$ DECLARE b date; BEGIN
		SELECT max(to_date(substring(c.relname from 13), 'YYYYMMDD')) + 1 INTO b FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
		 WHERE i.inhparent = 'pqr.observation'::regclass AND c.relname ~ '^observation_[0-9]{8}$';
		EXECUTE format('CREATE TABLE pqr.observation_test_future PARTITION OF pqr.observation FOR VALUES FROM (%L) TO (MAXVALUE)', b::timestamp AT TIME ZONE 'UTC');
		ALTER TABLE pqr.observation_test_future ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
		END $$`); err != nil {
		t.Fatal(err)
	}
	return db
}

// NewEmpty creates a database for this test, unmigrated, and drops it
// afterwards: for tests of a migration itself.
func NewEmpty(t testing.TB) *sql.DB {
	t.Helper()
	base := os.Getenv("PQR_TEST_DATABASE_URL")
	if base == "" {
		if os.Getenv("PQR_REQUIRE_DATABASE") != "" {
			t.Fatal("PQR_TEST_DATABASE_URL is not set")
		}
		t.Skip("PQR_TEST_DATABASE_URL not set; skipping database test")
	}
	ctx := context.Background()
	admin, err := store.Open(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "t_" + hex.EncodeToString(b)
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	dsn := dbnameRE.ReplaceAllString(base, "dbname="+name)
	if dsn == base {
		dsn = fmt.Sprintf("%s dbname=%s", base, name)
	}
	db, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		_, _ = admin.ExecContext(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
		admin.Close()
	})
	return db
}

// Test passwords for the Stage 3 roles. Roles are cluster-wide, so every test
// database shares them; the passwords only ever exist on test servers.
const (
	AppPassword    = "pqr-test-app"
	GraderPassword = "pqr-test-grader"
)

var (
	rolesOnce sync.Once
	rolesErr  error
)

var userRE = regexp.MustCompile(`user=\S+`)
var passwordRE = regexp.MustCompile(`password=\S+`)

// Roles returns connections to db's database as pqr_app and pqr_grader, the
// roles the application and the signer's tools use: not superusers, and
// unable to bypass row security, so tests see what production sees.
func Roles(t testing.TB, db *sql.DB) (app, grader *sql.DB) {
	t.Helper()
	ctx := context.Background()
	var name string
	if err := db.QueryRowContext(ctx, `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	// Once per test process; packages run in parallel processes, so a
	// concurrent ALTER ROLE from another one is retried.
	rolesOnce.Do(func() {
		for _, r := range [][2]string{{"pqr_app", AppPassword}, {"pqr_grader", GraderPassword}} {
			for try := 0; ; try++ {
				_, err := db.ExecContext(ctx, fmt.Sprintf("ALTER ROLE %s LOGIN PASSWORD '%s'", r[0], r[1]))
				if err == nil {
					break
				}
				if try == 20 || !strings.Contains(err.Error(), "concurrently") {
					rolesErr = err
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
	})
	if rolesErr != nil {
		t.Fatal(rolesErr)
	}
	open := func(user, pw string) *sql.DB {
		dsn := dbnameRE.ReplaceAllString(os.Getenv("PQR_TEST_DATABASE_URL"), "dbname="+name)
		if !dbnameRE.MatchString(dsn) {
			dsn += " dbname=" + name
		}
		dsn = userRE.ReplaceAllString(dsn, "user="+user)
		if passwordRE.MatchString(dsn) {
			dsn = passwordRE.ReplaceAllString(dsn, "password="+pw)
		} else {
			dsn += " password=" + pw
		}
		c, err := store.Open(ctx, dsn)
		if err != nil {
			t.Fatalf("connecting as %s: %v", user, err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	return open("pqr_app", AppPassword), open("pqr_grader", GraderPassword)
}
