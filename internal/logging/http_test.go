package logging

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func TestHTTPLogsStatusAndLevel(t *testing.T) {
	for _, test := range []struct {
		status int
		level  zapcore.Level
	}{
		{http.StatusNoContent, zap.InfoLevel},
		{http.StatusTeapot, zap.WarnLevel},
		{http.StatusInternalServerError, zap.ErrorLevel},
	} {
		core, records := observer.New(zap.DebugLevel)
		handler := HTTP(zap.New(core), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(test.status)
		}))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/xrpc/example?secret=value", nil))
		if records.Len() != 1 {
			t.Fatalf("status %d records = %d", test.status, records.Len())
		}
		record := records.All()[0]
		if record.Level != test.level || record.ContextMap()["status"] != int64(test.status) || record.ContextMap()["path"] != "/xrpc/example" {
			t.Fatalf("status %d record = %+v", test.status, record)
		}
	}
}

func TestHTTPPreservesHijacker(t *testing.T) {
	var hijacker http.Hijacker
	handler := HTTP(zap.NewNop(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hijacker, _ = w.(http.Hijacker)
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/xrpc/com.atproto.sync.subscribeRepos", nil))
	if hijacker == nil {
		t.Fatal("hijacker removed")
	}
	if _, _, err := hijacker.Hijack(); err == nil {
		t.Fatal("recorder unexpectedly supported hijacking")
	}
}
