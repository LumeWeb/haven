//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"
	"unicode/utf8"

	plc "go.lumeweb.com/hearth/plc"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"go.lumeweb.com/hearth/core"
)

// PLCDirectory trusts only an operator-selected HTTPS directory for DID
// membership and currentness. Its injected client is a test seam; the default
// refuses proxies, redirects, untrusted certificates and private addresses.
type PLCDirectory struct {
	did         syntax.DID
	last, audit string
	client      *http.Client
}

func plcTarget(did syntax.DID, origin string) (string, error) {
	if _, err := syntax.ParseDID(did.String()); err != nil || did.Method() != "plc" {
		return "", core.ErrInvalid
	}
	verified, err := publicOrigin(origin)
	if err != nil || verified != origin {
		return "", core.ErrInvalid
	}
	return origin + "/" + url.PathEscape(did.String()), nil
}
func NewPLCDirectory(did syntax.DID, origin string, client *http.Client) (*PLCDirectory, error) {
	target, err := plcTarget(did, origin)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = newPublicHTTPClient(5 * time.Second)
	}
	return &PLCDirectory{did, target + "/log/last", target + "/log/audit", client}, nil
}
func (d *PLCDirectory) fetch(ctx context.Context, target string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, core.ErrInvalid
	}
	resp, err := d.client.Do(req)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, err
	}
	if resp == nil || resp.Body == nil {
		return nil, core.ErrInvalid
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, core.ErrDenied
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32769))
	if err != nil {
		return nil, err
	}
	if len(body) > 32768 {
		return nil, core.ErrTooLarge
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return body, nil
}
func (d *PLCDirectory) CurrentPLC(ctx context.Context, did syntax.DID) (plc.PLCCurrent, error) {
	if d == nil || did != d.did {
		return plc.PLCCurrent{}, core.ErrDenied
	}
	body, err := d.fetch(ctx, d.last)
	if err != nil {
		return plc.PLCCurrent{}, err
	}
	id, err := plc.PLCOperationCID(body)
	if err != nil {
		return plc.PLCCurrent{}, err
	}
	return plc.PLCCurrent{DID: d.did, CID: id, Operation: bytes.Clone(body)}, ctx.Err()
}
func validPLCCID(id cid.Cid) bool {
	if !id.Defined() {
		return false
	}
	p := id.Prefix()
	return p.Version == 1 && p.Codec == cid.DagCBOR && p.MhType == multihash.SHA2_256 && p.MhLength == 32
}
func (d *PLCDirectory) PreviousPLC(ctx context.Context, did syntax.DID, previous cid.Cid) (plc.PLCCurrent, error) {
	zero := plc.PLCCurrent{}
	if d == nil || did != d.did {
		return zero, core.ErrDenied
	}
	if !validPLCCID(previous) {
		return zero, core.ErrInvalid
	}
	body, err := d.fetch(ctx, d.audit)
	if err != nil {
		return zero, err
	}
	if err = plcAuditPreflight(body); err != nil {
		return zero, err
	}
	var entries []map[string]json.RawMessage
	if len(bytes.TrimSpace(body)) == 0 || bytes.TrimSpace(body)[0] != '[' || json.Unmarshal(body, &entries) != nil {
		return zero, core.ErrInvalid
	}
	if len(entries) > 128 {
		return zero, core.ErrTooLarge
	}
	matches := 0
	var selected json.RawMessage
	live := false
	for _, entry := range entries {
		if len(entry) != 5 {
			return zero, core.ErrInvalid
		}
		for _, name := range []string{"did", "cid", "createdAt", "nullified", "operation"} {
			if _, ok := entry[name]; !ok {
				return zero, core.ErrInvalid
			}
		}
		for _, name := range []string{"did", "cid", "createdAt"} {
			v := bytes.TrimSpace(entry[name])
			if len(v) == 0 || v[0] != '"' {
				return zero, core.ErrInvalid
			}
		}
		flag := bytes.TrimSpace(entry["nullified"])
		op := bytes.TrimSpace(entry["operation"])
		if !bytes.Equal(flag, []byte("true")) && !bytes.Equal(flag, []byte("false")) || len(op) == 0 || op[0] != '{' {
			return zero, core.ErrInvalid
		}
		var actor, rawID, created string
		var nullified bool
		if json.Unmarshal(entry["did"], &actor) != nil || json.Unmarshal(entry["cid"], &rawID) != nil || json.Unmarshal(entry["createdAt"], &created) != nil || json.Unmarshal(flag, &nullified) != nil {
			return zero, core.ErrInvalid
		}
		if actor != d.did.String() {
			return zero, core.ErrDenied
		}
		if len(created) > 64 {
			return zero, core.ErrInvalid
		}
		if _, err = time.Parse(time.RFC3339Nano, created); err != nil {
			return zero, core.ErrInvalid
		}
		entryID, err := cid.Decode(rawID)
		if err != nil || !validPLCCID(entryID) || entryID.String() != rawID {
			return zero, core.ErrInvalid
		}
		if entryID.Equals(previous) {
			matches++
			selected = entry["operation"]
			live = !nullified
		}
	}
	if matches != 1 || !live {
		return zero, core.ErrDenied
	}
	id, err := plc.PLCOperationCID(selected)
	if err != nil || !id.Equals(previous) {
		return zero, core.ErrInvalid
	}
	return plc.PLCCurrent{DID: d.did, CID: id, Operation: bytes.Clone(selected)}, ctx.Err()
}
func plcAuditPreflight(raw []byte) error {
	if !utf8.Valid(raw) {
		return core.ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var scan func(int) error
	scan = func(depth int) error {
		if depth > 32 {
			return core.ErrTooLarge
		}
		token, err := decoder.Token()
		if err != nil {
			return core.ErrInvalid
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return core.ErrInvalid
				}
				name, ok := key.(string)
				if !ok || seen[name] {
					return core.ErrInvalid
				}
				seen[name] = true
				if err = scan(depth + 1); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return core.ErrInvalid
			}
		case '[':
			for decoder.More() {
				if err = scan(depth + 1); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return core.ErrInvalid
			}
		default:
			return core.ErrInvalid
		}
		return nil
	}
	if err := scan(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return core.ErrInvalid
	}
	return nil
}
