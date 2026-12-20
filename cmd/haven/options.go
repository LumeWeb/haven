//go:build cgo

package main

import (
	"errors"
	"fmt"
	"strings"

	"go.lumeweb.com/haven/internal/host"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/urfave/cli/v3"
)

const (
	defaultPLCDirectory  = "https://plc.directory"
	defaultListenAddress = "127.0.0.1:3000"
)

type commonOptions struct {
	dataDir      string
	didRaw       string
	serviceRaw   string
	handleRaw    string
	endpoint     string
	keyPath      string
	passwordPath string
	plcDirectory string
}

func newCommonOptions() commonOptions {
	return commonOptions{plcDirectory: defaultPLCDirectory}
}

func (o *commonOptions) flags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "data-dir", Usage: "private actor directory", Destination: &o.dataDir},
		&cli.StringFlag{Name: "did", Usage: "hosted actor DID", Destination: &o.didRaw},
		&cli.StringFlag{Name: "service-did", Usage: "service DID for legacy JWT issuer", Destination: &o.serviceRaw},
		&cli.StringFlag{Name: "handle", Usage: "hosted handle", Destination: &o.handleRaw},
		&cli.StringFlag{Name: "endpoint", Usage: "published public PDS HTTPS endpoint", Destination: &o.endpoint},
		&cli.StringFlag{Name: "key-file", Usage: "private hex-encoded K256 signing key file", Destination: &o.keyPath},
		&cli.StringFlag{Name: "password-file", Usage: "private owner password file", Destination: &o.passwordPath},
		&cli.StringFlag{Name: "plc-directory", Usage: "trusted public PLC directory origin", Value: defaultPLCDirectory, Destination: &o.plcDirectory},
	}
}

func (o *commonOptions) config() (host.Config, error) {
	did, err := syntax.ParseDID(o.didRaw)
	if err != nil {
		return host.Config{}, err
	}
	service, err := syntax.ParseDID(o.serviceRaw)
	if err != nil {
		return host.Config{}, err
	}
	handle, err := syntax.ParseHandle(o.handleRaw)
	if err != nil || handle.Normalize() != handle {
		return host.Config{}, errors.New("invalid hosted handle")
	}
	keyText, err := privateFile(o.keyPath, 128)
	if err != nil {
		return host.Config{}, fmt.Errorf("signing key file: %w", err)
	}
	key, err := atcrypto.ParsePrivateMultibase(strings.TrimSpace(string(keyText)))
	if err != nil { // Also accept a strictly 64-character lower-case hex K256 key.
		key, err = loadHexK256(keyText)
		if err != nil {
			return host.Config{}, errors.New("invalid K256 signing key")
		}
	}
	if _, ok := key.(*atcrypto.PrivateKeyK256); !ok {
		return host.Config{}, errors.New("expected K256 signing key")
	}
	password, err := privateFile(o.passwordPath, 128)
	if err != nil {
		return host.Config{}, fmt.Errorf("password file: %w", err)
	}
	identity, err := host.NewRemoteIdentity(o.plcDirectory)
	if err != nil {
		return host.Config{}, err
	}
	return host.Config{
		DID:        did,
		ServiceDID: service,
		Handle:     handle,
		Endpoint:   o.endpoint,
		DataDir:    o.dataDir,
		Key:        key,
		Password:   trimmedSecret(password),
		Identity:   identity,
	}, nil
}
