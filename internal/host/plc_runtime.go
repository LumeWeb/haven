//go:build cgo

package host

import (
	"context"
	"net/http"
	"time"

	plc "go.lumeweb.com/hearth/plc"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
	pdshttp "go.lumeweb.com/hearth/transport/http"
)

// preparePLCHost is an explicit opt-in effect. No PLC custody or remote client
// is constructed for ordinary hosting. No directory request happens at startup.
func preparePLCHost(ctx context.Context, c Config, repository *core.Repository, actor *sqlite.Authority, policy *legacyauth.Policy, authenticate func(*http.Request) (core.Principal, error), repoPublic atcrypto.PublicKey) (*pdshttp.PLCHandler, *operatorPLCConfirmation, error) {
	if !c.PLCOperator && !c.PLCSubmit {
		return nil, nil, nil
	}
	rotation, err := LoadPLCRotationKey(c.PLCRotationKeyFile, repoPublic)
	if err != nil {
		return nil, nil, err
	}
	directory, err := NewPLCDirectory(c.DID, c.PLCOrigin, c.PLCClient)
	if err != nil {
		return nil, nil, err
	}
	var signing pdshttp.PLCSigner
	var submitting pdshttp.PLCSubmitter
	var confirm *operatorPLCConfirmation
	if c.PLCOperator {
		console := c.PLCConsole
		if console == nil {
			console, err = OpenPLCConsole()
			if err != nil {
				return nil, nil, err
			}
		}
		confirm, err = newOperatorPLCConfirmation(c.DID, console, time.Now, nil)
		if err != nil {
			_ = console.Close()
			return nil, nil, err
		}
		signing, err = plc.NewPLCServiceWithTimeout(c.DID, actor, directory, rotation, policy, confirm, 75*time.Second)
		if err != nil {
			_ = confirm.Close()
			return nil, nil, err
		}
	}
	if c.PLCSubmit {
		publisher, e := NewPLCPublisher(c.DID, c.PLCOrigin, c.PLCClient)
		if e != nil {
			if confirm != nil {
				_ = confirm.Close()
			}
			return nil, nil, e
		}
		key, e := rotation.PLCPublicKey(ctx)
		if e != nil {
			if confirm != nil {
				_ = confirm.Close()
			}
			return nil, nil, e
		}
		submitting, e = plc.NewPLCSubmitService(plc.PLCSubmitTarget{DID: c.DID, Handle: c.Handle, Endpoint: c.Endpoint, RotationKeys: []string{key}}, actor, repository, directory, publisher, policy)
		if e != nil {
			if confirm != nil {
				_ = confirm.Close()
			}
			return nil, nil, e
		}
	}
	handler, err := pdshttp.NewPLCHandler(c.DID, signing, submitting, authenticate)
	if err != nil {
		if confirm != nil {
			_ = confirm.Close()
		}
		return nil, nil, err
	}
	return handler, confirm, nil
}
