//go:build linux && cgo

package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPLCConsoleChild(t *testing.T) {
	if os.Getenv("HAVEN_PLC_CONSOLE_CHILD") != "yes" {
		return
	}
	console, err := OpenPLCConsole()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = console.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	answer, err := console.Exchange(ctx, "Exact candidate: safe-test-only\n", func() (string, error) { return "TESTCODE", nil })
	if err != nil || answer != "approve TESTCODE" {
		t.Fatalf("operator console response %q: %v", answer, err)
	}
}
func TestPLCConsoleRejectsNonTTYAndRestoresPrivatePTY(t *testing.T) {
	if _, err := OpenPLCConsole(); err == nil {
		t.Fatal("headless process acquired operator console")
	} // test runner has non-terminal stdin
	runConsoleExchange(t, []byte("approve TESTCODE\n"))
}

// TestPLCConsoleAcceptsPastedApproval verifies that an approval pasted as a
// single CR LF-terminated line is accepted instead of denied.
func TestPLCConsoleAcceptsPastedApproval(t *testing.T) {
	runConsoleExchange(t, []byte("approve TESTCODE\r\n"))
}

func runConsoleExchange(t *testing.T, input []byte) {
	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("PTY unavailable: %v", err)
	}
	defer func() { _ = unix.Close(master) }()
	if err = unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(master, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := unix.Open(fmt.Sprintf("/dev/pts/%d", n), unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(slave), "child PLC terminal")
	defer func() { _ = file.Close() }()
	if err = unix.Fchmod(slave, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := unix.IoctlGetTermios(slave, unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestPLCConsoleChild$")
	cmd.Env = append(os.Environ(), "HAVEN_PLC_CONSOLE_CHILD=yes")
	cmd.Stdin = file
	cmd.Stdout = file
	cmd.Stderr = file
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.Now().Add(6 * time.Second)
	var transcript strings.Builder
	answered := false
	for time.Now().Before(deadline) {
		select {
		case err = <-done:
			after, e := unix.IoctlGetTermios(slave, unix.TCGETS)
			if e != nil {
				t.Fatal(e)
			}
			if err != nil || !answered || after.Lflag != before.Lflag || after.Iflag != before.Iflag || after.Oflag != before.Oflag {
				t.Fatalf("terminal operation failed or left raw mode: %v answered=%v transcript=%q", err, answered, transcript.String())
			}
			return
		default:
		}
		fds := []unix.PollFd{{Fd: int32(master), Events: unix.POLLIN}}
		_, e := unix.Poll(fds, 20)
		if errors.Is(e, unix.EINTR) {
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		var data [512]byte
		count, e := unix.Read(master, data[:])
		if e != nil && !errors.Is(e, unix.EAGAIN) && !errors.Is(e, unix.EIO) {
			t.Fatal(e)
		}
		if count > 0 {
			transcript.Write(data[:count])
		}
		if !answered && strings.Contains(transcript.String(), "Type exactly: approve TESTCODE") {
			if _, e = unix.Write(master, input); e != nil {
				t.Fatal(e)
			}
			answered = true
		}
	}
	_ = cmd.Process.Kill()
	<-done
	t.Fatalf("operator terminal did not complete: %q", transcript.String())
}
