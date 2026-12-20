package logging

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestNewBuildsConfiguredEncoderAndLevel(t *testing.T) {
	var output bytes.Buffer
	logger, err := New(Options{Level: "debug", Format: "json", Output: &output})
	if err != nil {
		t.Fatal(err)
	}
	logger.Debug("visible")
	if !strings.Contains(output.String(), `"level":"debug"`) || !strings.Contains(output.String(), `"msg":"visible"`) {
		t.Fatalf("debug record: %s", output.String())
	}
}

func TestNewRejectsInvalidOptions(t *testing.T) {
	if _, err := New(Options{Level: "loud"}); err == nil {
		t.Fatal("invalid level accepted")
	}
	if _, err := New(Options{Format: "xml"}); err == nil {
		t.Fatal("invalid format accepted")
	}
}

func TestContextRoundTripAndNilFallback(t *testing.T) {
	if FromContext(context.Background()).Core() == nil {
		t.Fatal("empty context returned nil logger")
	}
	core, records := observer.New(zap.DebugLevel)
	logger := zap.New(core)
	ctx := WithLogger(context.Background(), logger)
	FromContext(ctx).Info("carried")
	if records.Len() != 1 {
		t.Fatalf("records = %d", records.Len())
	}
	if OrNop(nil) == nil {
		t.Fatal("nil logger fallback")
	}
}
