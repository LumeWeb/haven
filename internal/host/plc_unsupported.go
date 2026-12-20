//go:build !linux && cgo

package host

import (
	"context"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"go.lumeweb.com/hearth/plc"
)

type RotationKey struct{}

func (*RotationKey) PLCPublicKey(context.Context) (string, error) { return "", plc.ErrUnsupported }
func (*RotationKey) SignPLCBytes(context.Context, []byte) ([]byte, error) {
	return nil, plc.ErrUnsupported
}
func LoadPLCRotationKey(string, atcrypto.PublicKey) (*RotationKey, error) {
	return nil, plc.ErrUnsupported
}
func OpenPLCConsole() (PLCConsole, error) { return nil, plc.ErrUnsupported }
