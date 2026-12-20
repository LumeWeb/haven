//go:build linux && cgo

package host

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"go.lumeweb.com/hearth/core"
	"golang.org/x/sys/unix"
)

// OpenPLCConsole requires stdin to be the private, foreground controlling
// terminal. It never reads stdin or falls back to an arbitrary path. Reopening
// the verified slave grants the console its own nonblocking descriptor.
func OpenPLCConsole() (PLCConsole, error) {
	var source unix.Stat_t
	if unix.Fstat(0, &source) != nil || !privatePLCSlave(&source) || foregroundPLC(0) != nil {
		return nil, core.ErrDenied
	}
	probe, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, core.ErrDenied
	}
	device, deviceErr := unix.IoctlGetInt(probe, unix.TIOCGDEV)
	foregroundErr := foregroundPLC(probe)
	_ = unix.Close(probe)
	if deviceErr != nil || foregroundErr != nil || uint64(uint32(device)) != source.Rdev {
		return nil, core.ErrDenied
	}
	fd, err := unix.Open("/proc/self/fd/0", unix.O_RDWR|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, core.ErrDenied
	}
	console := &linuxPLCConsole{fd: fd, identity: source}
	if console.verify() != nil {
		_ = unix.Close(fd)
		return nil, core.ErrDenied
	}
	return console, nil
}
func privatePLCSlave(st *unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFCHR && st.Mode&07777 == 0600 && st.Uid == uint32(unix.Geteuid())
}
func foregroundPLC(fd int) error {
	group, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if err != nil || group != unix.Getpgrp() {
		return core.ErrDenied
	}
	session, err := unix.IoctlGetInt(fd, unix.TIOCGSID)
	own, e := unix.Getsid(0)
	if err != nil || e != nil || session != own {
		return core.ErrDenied
	}
	return nil
}

type linuxPLCConsole struct {
	mu       sync.Mutex
	fd       int
	identity unix.Stat_t
	closed   atomic.Bool
}

func (c *linuxPLCConsole) verify() error {
	if c.closed.Load() {
		return core.ErrDenied
	}
	var actual unix.Stat_t
	if unix.Fstat(c.fd, &actual) != nil || !privatePLCSlave(&actual) || actual.Dev != c.identity.Dev || actual.Ino != c.identity.Ino || actual.Rdev != c.identity.Rdev {
		return core.ErrDenied
	}
	return foregroundPLC(c.fd)
}
func (c *linuxPLCConsole) ready(ctx context.Context, mask int16) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.verify(); err != nil {
			return err
		}
		fds := []unix.PollFd{{Fd: int32(c.fd), Events: mask}}
		_, err := unix.Poll(fds, 20)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return core.ErrDenied
		}
		if fds[0].Revents&mask != 0 {
			return c.verify()
		}
	}
}
func (c *linuxPLCConsole) write(ctx context.Context, text string) error {
	text = strings.ReplaceAll(text, "\n", "\r\n")
	for len(text) > 0 {
		if err := c.ready(ctx, unix.POLLOUT); err != nil {
			return err
		}
		n, err := unix.Write(c.fd, []byte(text))
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil || n <= 0 {
			return core.ErrDenied
		}
		text = text[n:]
	}
	return c.verify()
}

// Terminal I/O and termios restoration stay on one OS thread with only the
// terminal stop signals masked. A failed mask restoration retires that thread.
func plcTerminalThread() (func(), error) {
	runtime.LockOSThread()
	var blocked, previous unix.Sigset_t
	blocked.Val[0] = 1<<(unix.SIGTTIN-1) | 1<<(unix.SIGTTOU-1)
	if unix.PthreadSigmask(unix.SIG_BLOCK, &blocked, &previous) != nil {
		runtime.UnlockOSThread()
		return nil, core.ErrDenied
	}
	return func() {
		if unix.PthreadSigmask(unix.SIG_SETMASK, &previous, nil) != nil {
			runtime.Goexit()
		}
		runtime.UnlockOSThread()
	}, nil
}
func (c *linuxPLCConsole) Exchange(ctx context.Context, frame string, challenge func() (string, error)) (answer string, err error) {
	if c == nil || len(frame) > 16*32768 {
		return "", core.ErrInvalid
	}
	if !c.mu.TryLock() {
		return "", core.ErrConflict
	}
	defer c.mu.Unlock()
	restore, err := plcTerminalThread()
	if err != nil {
		return "", err
	}
	defer restore()
	if err = ctx.Err(); err != nil {
		return "", err
	}
	if err = c.verify(); err != nil {
		return "", err
	}
	saved, err := unix.IoctlGetTermios(c.fd, unix.TCGETS)
	if err != nil {
		return "", core.ErrDenied
	}
	private := *saved
	private.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	private.Iflag &^= unix.ICRNL | unix.INLCR | unix.IGNCR | unix.ISTRIP | unix.IXON | unix.IXOFF | unix.PARMRK
	private.Oflag &^= unix.OPOST
	private.Cc[unix.VMIN] = 1
	private.Cc[unix.VTIME] = 0
	if unix.IoctlSetTermios(c.fd, unix.TCSETS, &private) != nil {
		return "", core.ErrDenied
	}
	defer func() {
		if unix.IoctlSetTermios(c.fd, unix.TCSETS, saved) != nil || ctx.Err() != nil || c.verify() != nil {
			err = core.ErrDenied
		}
	}()
	if unix.IoctlSetInt(c.fd, unix.TCFLSH, unix.TCIFLUSH) != nil {
		return "", core.ErrDenied
	}
	if err = c.write(ctx, frame); err != nil {
		return "", err
	}
	if challenge == nil {
		return "", ctx.Err()
	}
	if unix.IoctlSetInt(c.fd, unix.TCFLSH, unix.TCIFLUSH) != nil {
		return "", core.ErrDenied
	}
	code, e := challenge()
	if e != nil {
		return "", core.ErrDenied
	}
	if err = c.write(ctx, "Fresh approval for only this candidate. Type exactly: approve "+code+"\n> "); err != nil {
		return "", err
	}
	var line [128]byte
	length := 0
	for {
		if err = c.ready(ctx, unix.POLLIN); err != nil {
			return "", err
		}
		var input [129]byte
		n, e := unix.Read(c.fd, input[:])
		if errors.Is(e, unix.EINTR) || errors.Is(e, unix.EAGAIN) {
			continue
		}
		if e != nil || n <= 0 {
			return "", core.ErrDenied
		}
		for i, b := range input[:n] {
			if b == '\n' || b == '\r' {
				if length == 0 {
					return "", core.ErrDenied
				}
				if i+1 < n {
					// A pasted line ends with a CR LF pair; ignore only that
					// counterpart and require the chunk to end there.
					if (input[i+1] != '\n' && input[i+1] != '\r') || i+2 != n {
						return "", core.ErrDenied
					}
				}
				if err = c.verify(); err != nil {
					return "", err
				}
				return string(line[:length]), nil
			}
			if b < 32 || b > 126 || length == len(line) {
				return "", core.ErrDenied
			}
			line[length] = b
			length++
		}
	}
}
func (c *linuxPLCConsole) Close() error {
	if c == nil {
		return nil
	}
	c.closed.Store(true)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd < 0 {
		return nil
	}
	err := unix.Close(c.fd)
	c.fd = -1
	return err
}
