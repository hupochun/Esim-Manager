package android

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenSQLiteReadWriteAndReadOnly(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "mmssms.db")
	ctx := context.Background()

	// Read-only open on non-existent file must fail without creating it.
	if db, err := OpenSQLite(ctx, dbPath, true); err == nil {
		_ = db.Close()
		t.Fatalf("expected OpenSQLite(readOnly=true) on missing file to fail")
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("expected missing file not to be created in readOnly mode")
	}

	// Open read-write, enable WAL mode, create schema, and insert rows.
	rwDB, err := OpenSQLite(ctx, dbPath, false)
	if err != nil {
		t.Fatalf("OpenSQLite(readOnly=false): %v", err)
	}
	defer rwDB.Close()

	if _, err := rwDB.ExecContext(ctx, `
		PRAGMA journal_mode = WAL;
		CREATE TABLE sms (_id INTEGER PRIMARY KEY, address TEXT, body TEXT, read INTEGER);
		INSERT INTO sms (_id, address, body, read) VALUES (1, '+15550101', 'Hello Android 13', 0);
	`); err != nil {
		t.Fatalf("seed sqlite db: %v", err)
	}

	// Inspect columns helper
	cols, err := SQLiteTableColumns(ctx, rwDB, "sms")
	if err != nil {
		t.Fatalf("SQLiteTableColumns: %v", err)
	}
	for _, want := range []string{"_id", "address", "body", "read"} {
		if !cols[want] {
			t.Fatalf("missing column %q in %v", want, cols)
		}
	}
	if _, err := SQLiteTableColumns(ctx, rwDB, "sms; DROP TABLE sms"); err == nil {
		t.Fatalf("expected SQLiteTableColumns to reject invalid table name")
	}

	// Open read-only against WAL database and verify reads succeed while writes fail.
	roDB, err := OpenSQLite(ctx, dbPath, true)
	if err != nil {
		t.Fatalf("OpenSQLite(readOnly=true): %v", err)
	}
	defer roDB.Close()

	var body string
	if err := roDB.QueryRowContext(ctx, "SELECT body FROM sms WHERE _id = 1").Scan(&body); err != nil {
		t.Fatalf("readOnly SELECT failed: %v", err)
	}
	if body != "Hello Android 13" {
		t.Fatalf("SELECT body = %q, want %q", body, "Hello Android 13")
	}

	var busyTimeout int
	if err := roDB.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatalf("PRAGMA busy_timeout: %v", err)
	}
	if busyTimeout != defaultBusyTimeout {
		t.Fatalf("busy_timeout = %d, want %d", busyTimeout, defaultBusyTimeout)
	}

	if _, err := roDB.ExecContext(ctx, "UPDATE sms SET read = 1 WHERE _id = 1"); err == nil {
		t.Fatalf("expected UPDATE on readOnly DB to fail due to PRAGMA query_only=1")
	}

	// Verify read-only file permissions fallback (mode=ro) also works.
	if err := rwDB.Close(); err != nil {
		t.Fatalf("close rwDB: %v", err)
	}
	if err := roDB.Close(); err != nil {
		t.Fatalf("close roDB: %v", err)
	}
	if err := os.Chmod(dbPath, 0o444); err != nil {
		t.Fatalf("chmod 0444: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dbPath, 0o600) })

	roDB2, err := OpenSQLite(ctx, dbPath, true)
	if err != nil {
		t.Fatalf("OpenSQLite(readOnly=true) on 0444 file failed: %v", err)
	}
	defer roDB2.Close()

	var count int
	if err := roDB2.QueryRowContext(ctx, "SELECT COUNT(*) FROM sms").Scan(&count); err != nil || count != 1 {
		t.Fatalf("SELECT COUNT(*) on 0444 db = (%d, %v), want (1, nil)", count, err)
	}
}

func TestPickBestSQLitePath(t *testing.T) {
	tmp := t.TempDir()
	ctx := context.Background()

	emptyPath := filepath.Join(tmp, "empty.db")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	garbagePath := filepath.Join(tmp, "not_sqlite.db")
	if err := os.WriteFile(garbagePath, []byte("not a valid sqlite file at all"), 0o600); err != nil {
		t.Fatalf("write garbage: %v", err)
	}

	olderDB := filepath.Join(tmp, "ce_mmssms.db")
	newerDB := filepath.Join(tmp, "de_mmssms.db")
	for _, p := range []string{olderDB, newerDB} {
		db, err := OpenSQLite(ctx, p, false)
		if err != nil {
			t.Fatalf("create %s: %v", p, err)
		}
		if _, err := db.ExecContext(ctx, "CREATE TABLE t (id INTEGER PRIMARY KEY)"); err != nil {
			_ = db.Close()
			t.Fatalf("init %s: %v", p, err)
		}
		_ = db.Close()
	}

	now := time.Now()
	olderTime := now.Add(-2 * time.Hour)
	newerTime := now.Add(-10 * time.Minute)
	if err := os.Chtimes(olderDB, olderTime, olderTime); err != nil {
		t.Fatalf("chtimes olderDB: %v", err)
	}
	if err := os.Chtimes(newerDB, newerTime, newerTime); err != nil {
		t.Fatalf("chtimes newerDB: %v", err)
	}

	missingPath := filepath.Join(tmp, "does_not_exist.db")
	if got := PickBestSQLitePath(missingPath, emptyPath, garbagePath); got != "" {
		t.Fatalf("PickBestSQLitePath(invalid candidates) = %q, want empty", got)
	}

	got := PickBestSQLitePath(missingPath, emptyPath, garbagePath, olderDB, newerDB)
	if got != newerDB {
		t.Fatalf("PickBestSQLitePath = %q, want %q", got, newerDB)
	}

	// Simulate newer WAL write on olderDB making olderDB the live database.
	walPath := olderDB + "-wal"
	if err := os.WriteFile(walPath, []byte("wal-bytes"), 0o600); err != nil {
		t.Fatalf("write wal: %v", err)
	}
	walTime := now.Add(-1 * time.Minute)
	if err := os.Chtimes(walPath, walTime, walTime); err != nil {
		t.Fatalf("chtimes wal: %v", err)
	}

	gotWAL := PickBestSQLitePath(olderDB, newerDB)
	if gotWAL != olderDB {
		t.Fatalf("PickBestSQLitePath with fresher -wal = %q, want %q", gotWAL, olderDB)
	}
}

func TestPickBestSQLitePathPrefersPopulatedOverNewerEmptyStub(t *testing.T) {
	tmp := t.TempDir()
	ctx := context.Background()

	ceDB := filepath.Join(tmp, "ce_mmssms.db")
	deStub := filepath.Join(tmp, "de_mmssms.db")

	dbCE, err := OpenSQLite(ctx, ceDB, false)
	if err != nil {
		t.Fatalf("create ceDB: %v", err)
	}
	if _, err := dbCE.ExecContext(ctx, `
		CREATE TABLE sms (_id INTEGER PRIMARY KEY, body TEXT);
		INSERT INTO sms (_id, body) VALUES (1, 'real message');
	`); err != nil {
		_ = dbCE.Close()
		t.Fatalf("seed ceDB: %v", err)
	}
	_ = dbCE.Close()

	dbDE, err := OpenSQLite(ctx, deStub, false)
	if err != nil {
		t.Fatalf("create deStub: %v", err)
	}
	if _, err := dbDE.ExecContext(ctx, `CREATE TABLE sms (_id INTEGER PRIMARY KEY, body TEXT);`); err != nil {
		_ = dbDE.Close()
		t.Fatalf("seed deStub: %v", err)
	}
	_ = dbDE.Close()

	// Make the empty DE stub have a newer ModTime (as seen on Android 13 OEM ROMs).
	now := time.Now()
	older := now.Add(-24 * time.Hour)
	newer := now.Add(-1 * time.Minute)
	if err := os.Chtimes(ceDB, older, older); err != nil {
		t.Fatalf("chtimes ceDB: %v", err)
	}
	if err := os.Chtimes(deStub, newer, newer); err != nil {
		t.Fatalf("chtimes deStub: %v", err)
	}

	if got := PickBestSQLitePath(deStub, ceDB); got != ceDB {
		t.Fatalf("PickBestSQLitePath(empty newer DE, populated older CE) = %q, want %q", got, ceDB)
	}
}
