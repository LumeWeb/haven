//go:build cgo

package main

import (
	"strings"
	"testing"

	"github.com/urfave/cli/v3"
)

func flagSet(command *cli.Command) map[string]bool {
	names := make(map[string]bool)
	for _, flag := range command.Flags {
		for _, name := range flag.Names() {
			names[name] = true
		}
	}
	return names
}

func TestCLIExposesEverySupportedCommandAndFlag(t *testing.T) {
	base := []string{"data-dir", "did", "service-did", "handle", "endpoint", "key-file", "password-file", "plc-directory"}
	want := map[string][]string{
		"init":            base,
		"prepare-import":  append(append([]string{}, base...), "source-endpoint", "source-auth-file"),
		"import-repo":     append(append([]string{}, base...), "source-car-file", "import-id"),
		"activate-import": append(append([]string{}, base...), "import-id"),
		"serve-admission": append(append([]string{}, base...), "listen", "source-endpoint"),
		"serve-import":    append(append([]string{}, base...), "listen", "plc-submit", "plc-rotation-key-file"),
		"serve": append(append([]string{}, base...), "listen", "migration-destination", "appview-did", "appview-url",
			"oauth", "oauth-reset", "plc-operator", "plc-submit", "plc-rotation-key-file"),
	}
	commands := newCLI().Commands
	if len(commands) != len(want) {
		t.Fatalf("command count %d", len(commands))
	}
	for _, command := range commands {
		expected, ok := want[command.Name]
		if !ok {
			t.Fatalf("unexpected command %q", command.Name)
		}
		got := flagSet(command)
		if len(got) != len(expected) {
			t.Fatalf("%s flag count %d, want %d", command.Name, len(got), len(expected))
		}
		for _, name := range expected {
			if !got[name] {
				t.Fatalf("%s missing flag %q", command.Name, name)
			}
		}
	}
}

func TestCLIRequiresKnownCommand(t *testing.T) {
	for _, args := range [][]string{nil, {"unknown"}} {
		if err := run(args); err == nil || !strings.Contains(err.Error(), "usage: haven") {
			t.Fatalf("missing or unknown command accepted %v: %v", args, err)
		}
	}
}

func TestCLIRejectsFlagsOutsideTheCommandSurface(t *testing.T) {
	for _, args := range [][]string{
		{"init", "-oauth"},
		{"import-repo", "-source-auth-file", "unused"},
		{"activate-import", "-source-car-file", "unused"},
		{"serve-admission", "-source-auth-file", "unused"},
		{"serve-import", "-plc-operator"},
		{"serve-import", "-oauth"},
		{"serve", "-import-id", "unused"},
	} {
		if err := run(args); err == nil {
			t.Fatalf("unsupported flags accepted: %v", args)
		}
	}
}
