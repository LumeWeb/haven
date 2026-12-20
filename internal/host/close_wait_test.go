//go:build cgo

package host

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"time"

	"go.lumeweb.com/hearth/core"
)

type cancelingPLCConsole struct{ entered, closed chan struct{} }

func (c cancelingPLCConsole) Exchange(ctx context.Context, _ string, _ func() (string, error)) (string, error) {
	close(c.entered)
	<-ctx.Done()
	return "", ctx.Err()
}
func (c cancelingPLCConsole) Close() error { close(c.closed); return nil }
func TestCloseCancelsOperatorExchangeBeforeWaitingForHTTP(t *testing.T) {
	c := testConfig(t, t.TempDir())
	if err := Provision(context.Background(), c, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	app, err := Open(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	did, _, id, _ := plcHostFixture(t)
	console := cancelingPLCConsole{entered: make(chan struct{}), closed: make(chan struct{})}
	confirmation, err := newOperatorPLCConfirmation(did, console, time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	app.plc = confirmation
	principal := core.Principal{Subject: did, Proof: "owner"}
	state := core.Snapshot{DID: did, Head: core.Head{Commit: id}}
	served := make(chan struct{})
	app.routes = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(served)
		_ = confirmation.RequestPLCConfirmation(r.Context(), principal, state)
		w.WriteHeader(403)
	})
	go app.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/test", nil))
	<-console.entered
	finished := make(chan error, 1)
	go func() { finished <- app.Close() }()
	select {
	case err = <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(250 * time.Millisecond):
		_ = confirmation.Close()
		<-finished
		t.Fatal("Close waited on an operator exchange without canceling it")
	}
	<-served
	select {
	case <-console.closed:
	default:
		t.Fatal("operator console retained after shutdown")
	}
}
func TestCloseWaitsForAdmittedHTTPBeforeReleasingStorage(t *testing.T) {
	c := testConfig(t, t.TempDir())
	if err := Provision(context.Background(), c, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	app, err := Open(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	entered, release, served := make(chan struct{}), make(chan struct{}), make(chan struct{})
	app.routes = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { close(entered); <-release; w.WriteHeader(http.StatusOK) })
	go func() {
		defer close(served)
		app.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/test", nil))
	}()
	<-entered
	finished := make(chan error, 1)
	go func() { finished <- app.Close() }()
	select {
	case err = <-finished:
		t.Fatalf("actor storage closed under admitted handler: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-served
	if err = <-finished; err != nil {
		t.Fatal(err)
	}
}
