package android

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	sqliteDriverName   = "sqlite"
	defaultBusyTimeout = 3000
)

var sqlite3MagicHeader = []byte("SQLite format 3\x00")

// OpenSQLite opens a local SQLite database file in-process using pure-Go modernc.org/sqlite
// (CGO_ENABLED=0). It configures busy_timeout=3000 (ms), serializes pool access (MaxOpenConns=1)
// to avoid SQLITE_BUSY contention, and enforces query_only=1 when readOnly is true.
func OpenSQLite(ctx context.Context, path string, readOnly bool) (*sql.DB, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return nil, fmt.Errorf("sqlite path is empty")
	}

	if readOnly {
		info, err := os.Stat(cleanPath)
		if err != nil {
			return nil, fmt.Errorf("stat sqlite db %s: %w", cleanPath, err)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("sqlite path %s is a directory", cleanPath)
		}
	}

	// For readOnly, prefer query_only without mode=ro first so live Android WAL databases
	// remain readable even when -shm needs to be initialized; fall back to mode=ro if the
	// file or parent directory is read-only.
	dsn := buildSQLiteURI(cleanPath, readOnly, false)
	db, err := openAndConfigureSQLite(ctx, dsn, readOnly)
	if err != nil && readOnly {
		roDSN := buildSQLiteURI(cleanPath, true, true)
		if roDB, roErr := openAndConfigureSQLite(ctx, roDSN, true); roErr == nil {
			return roDB, nil
		}
		return nil, fmt.Errorf("open sqlite db %s (readOnly=%v): %w", cleanPath, readOnly, err)
	}
	if err != nil {
		return nil, fmt.Errorf("open sqlite db %s (readOnly=%v): %w", cleanPath, readOnly, err)
	}
	return db, nil
}

func openAndConfigureSQLite(ctx context.Context, dsn string, readOnly bool) (*sql.DB, error) {
	db, err := sql.Open(sqliteDriverName, dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout = %d", defaultBusyTimeout)); err != nil {
		_ = db.Close()
		return nil, err
	}
	if readOnly {
		if _, err := db.ExecContext(ctx, "PRAGMA query_only = 1"); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return db, nil
}

func buildSQLiteURI(path string, readOnly bool, forceModeRO bool) string {
	absPath := path
	if p, err := filepath.Abs(path); err == nil {
		absPath = p
	}
	q := url.Values{}
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", defaultBusyTimeout))
	if readOnly {
		q.Add("_pragma", "query_only(1)")
		if forceModeRO {
			q.Set("mode", "ro")
		}
	}
	u := url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(absPath),
		RawQuery: q.Encode(),
	}
	return u.String()
}

// PickBestSQLitePath inspects candidate database paths (e.g. Android DE /data/user_de/0/...
// vs CE /data/data/...) and returns the best existing, non-empty, readable SQLite 3 file.
// When multiple valid databases exist (such as an empty Direct Boot schema stub alongside
// a populated CE database on OEM ROMs), populated databases containing rows in known Android
// telephony/call tables (sms, threads, calls, siminfo) are preferred over empty stubs;
// otherwise the candidate with the freshest effective modification time (including any
// non-empty -wal journal) wins. Returns "" if no valid readable SQLite file exists.
func PickBestSQLitePath(paths ...string) string {
	type candidate struct {
		path      string
		effMod    time.Time
		size      int64
		populated bool
	}

	candidates := make([]candidate, 0, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil || info.IsDir() || info.Size() < int64(len(sqlite3MagicHeader)) {
			continue
		}
		if !isReadableSQLite3File(p) {
			continue
		}

		effMod := info.ModTime()
		if walInfo, walErr := os.Stat(p + "-wal"); walErr == nil && !walInfo.IsDir() && walInfo.Size() > 0 {
			if walInfo.ModTime().After(effMod) {
				effMod = walInfo.ModTime()
			}
		}

		candidates = append(candidates, candidate{
			path:   p,
			effMod: effMod,
			size:   info.Size(),
		})
	}

	if len(candidates) == 0 {
		return ""
	}
	if len(candidates) == 1 {
		return candidates[0].path
	}

	// Probe whether each candidate actually holds rows in Android telephony/call tables so an
	// empty schema-only Direct Boot stub with a newer boot mtime never hides the populated DB.
	for i := range candidates {
		candidates[i].populated = sqliteHasKnownDataRows(candidates[i].path)
	}

	best := candidates[0]
	for _, c := range candidates[1:] {
		if c.populated != best.populated {
			if c.populated {
				best = c
			}
			continue
		}
		if c.effMod.After(best.effMod) || (c.effMod.Equal(best.effMod) && c.size > best.size) {
			best = c
		}
	}
	return best.path
}

var knownAndroidDataTables = []string{"sms", "threads", "calls", "siminfo"}

func sqliteHasKnownDataRows(path string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	db, err := OpenSQLite(ctx, path, true)
	if err != nil {
		return false
	}
	defer db.Close()

	for _, tbl := range knownAndroidDataTables {
		var one int
		err := db.QueryRowContext(ctx, "SELECT 1 FROM "+tbl+" LIMIT 1").Scan(&one)
		if err == nil {
			return true
		}
	}
	return false
}

func isReadableSQLite3File(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	var hdr [16]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	return bytes.Equal(hdr[:], sqlite3MagicHeader)
}

// SQLiteTableColumns inspects PRAGMA table_info(<table>) and returns a lowercase set of column names.
func SQLiteTableColumns(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if db == nil {
		return nil, fmt.Errorf("nil sqlite db")
	}
	tbl := strings.TrimSpace(table)
	if tbl == "" {
		return nil, fmt.Errorf("empty table name")
	}
	for i := 0; i < len(tbl); i++ {
		c := tbl[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		if !ok {
			return nil, fmt.Errorf("invalid sqlite table name %q", table)
		}
	}

	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+tbl+")")
	if err != nil {
		return nil, fmt.Errorf("pragma table_info(%s): %w", tbl, err)
	}
	defer rows.Close()

	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			return nil, fmt.Errorf("scan table_info(%s): %w", tbl, err)
		}
		cols[strings.ToLower(strings.TrimSpace(name))] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return cols, nil
}
