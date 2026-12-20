//go:build cgo

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"go.lumeweb.com/hearth/core"
	"golang.org/x/sys/unix"
)

// openOwnedSQLite opens a private regular SQLite file under a single-process
// inode lock. Format identification is the responsibility of each authority;
// callers must not change journaling mode before identifying their database.
func openOwnedSQLite(ctx context.Context, path string) (_ *sql.DB, _ *os.File, _ os.FileInfo, err error) {
	if err = ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	if path == "" || path == ":memory:" {
		return nil, nil, nil, core.ErrInvalid
	}
	abs, e := filepath.Abs(path)
	if e != nil {
		return nil, nil, nil, e
	}
	if prior, e := os.Lstat(abs); e == nil && (!prior.Mode().IsRegular() || prior.Mode().Perm()&0077 != 0) {
		return nil, nil, nil, core.ErrInvalid
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, nil, nil, e
	}
	f, e := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, 0600)
	if e != nil {
		return nil, nil, nil, e
	}
	defer func() {
		if err != nil {
			_ = f.Close()
		}
	}()
	if e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return nil, nil, nil, fmt.Errorf("sqlite file already owned: %w", e)
	}
	info, e := f.Stat()
	if e != nil {
		return nil, nil, nil, e
	}
	var st unix.Stat_t
	if e = unix.Fstat(int(f.Fd()), &st); e != nil {
		return nil, nil, nil, e
	}
	current, e := os.Lstat(abs)
	if e != nil {
		return nil, nil, nil, e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || st.Nlink != 1 || !os.SameFile(info, current) {
		return nil, nil, nil, core.ErrInvalid
	}
	u := url.URL{Scheme: "file", Path: abs}
	q := u.Query()
	q.Set("_busy_timeout", "1000")
	q.Set("_synchronous", "FULL")
	u.RawQuery = q.Encode()
	db, e := sql.Open("sqlite3", u.String())
	if e != nil {
		return nil, nil, nil, e
	}
	defer func() {
		if err != nil {
			_ = db.Close()
		}
	}()
	db.SetMaxOpenConns(1)
	return db, f, info, nil
}
