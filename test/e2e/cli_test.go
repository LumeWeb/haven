//go:build e2e

package e2e

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCLIUsageSmoke(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) ([]byte, error) {
		command := exec.Command("go", append([]string{"run", "./cmd/haven"}, args...)...)
		command.Dir = root
		command.Env = os.Environ()
		return command.CombinedOutput()
	}

	help, err := run("--help")
	if err != nil {
		t.Fatalf("haven --help: %v\n%s", err, help)
	}
	for _, command := range []string{"init", "serve", "serve-admission", "serve-import"} {
		if !bytes.Contains(help, []byte(command)) {
			t.Fatalf("haven --help missing %s:\n%s", command, help)
		}
	}

	unknown, err := run("not-a-command")
	if err == nil {
		t.Fatalf("haven accepted an unknown command:\n%s", unknown)
	}
	if !bytes.Contains(unknown, []byte("usage: haven")) {
		t.Fatalf("unknown command did not print usage:\n%s", unknown)
	}
}
