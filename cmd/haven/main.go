//go:build cgo

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"go.lumeweb.com/haven/internal/logging"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

func privateFile(path string, maximum int) ([]byte, error) {
	if path == "" {
		return nil, errors.New("private file path required")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "private file")
	defer func() { _ = file.Close() }()
	var stat unix.Stat_t
	if err = unix.Fstat(fd, &stat); err != nil {
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0077 != 0 || stat.Nlink != 1 || stat.Uid != uint32(os.Getuid()) || stat.Size <= 0 || stat.Size > int64(maximum) {
		return nil, errors.New("private file ownership or mode rejected")
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil || len(data) > maximum {
		return nil, errors.New("private file read rejected")
	}
	return data, nil
}

func loadHexK256(raw []byte) (*atcrypto.PrivateKeyK256, error) {
	text := strings.TrimSpace(string(raw))
	if len(text) != 64 {
		return nil, errors.New("expected 32-byte lowercase hex key")
	}
	decoded, err := hex.DecodeString(text)
	if err != nil || hex.EncodeToString(decoded) != text {
		return nil, errors.New("expected lowercase hex key")
	}
	return atcrypto.ParsePrivateBytesK256(decoded)
}

func trimmedSecret(raw []byte) string {
	return strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
}

func run(args []string) error {
	return runWithLogger(args, zap.NewNop())
}

func runWithLogger(args []string, logger *zap.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return newCLI().Run(logging.WithLogger(ctx, logger), append([]string{"haven"}, args...))
}

func main() {
	logger, err := logging.New(logging.Options{
		Level:  os.Getenv("HAVEN_LOG_LEVEL"),
		Format: os.Getenv("HAVEN_LOG_FORMAT"),
		Output: os.Stderr,
	})
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "haven:", err)
		os.Exit(1)
	}
	defer func() { _ = logger.Sync() }()
	if err := runWithLogger(os.Args[1:], logger); err != nil {
		logger.Error("command failed", zap.Error(err))
		os.Exit(1)
	}
}
