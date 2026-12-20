//go:build cgo

package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"go.lumeweb.com/hearth/core"
)

func TestOpenRefusesAcknowledgedEventLogRollback(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	if err := Provision(ctx, c, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	app, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if err = app.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(c.DataDir, "events.sqlite")); err != nil {
		t.Fatal(err)
	}
	if reopened, e := Open(ctx, c); !errors.Is(e, core.ErrConflict) {
		if reopened != nil {
			_ = reopened.Close()
		}
		t.Fatalf("lost event log silently recreated: %v", e)
	}
}
