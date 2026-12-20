//go:build cgo

package host

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/bluesky-social/indigo/util/ssrf"
	"go.lumeweb.com/hearth/core"
)

// RemoteIdentity fetches only public HTTPS DID documents and handle evidence.
// It checks the actual connected address, disables proxies and redirects, and
// uses the platform trust store with ordinary hostname verification.
type RemoteIdentity struct {
	plc    string
	client *http.Client
	dns    *net.Resolver
}

func NewRemoteIdentity(plcDirectory string) (*RemoteIdentity, error) {
	if _, err := publicOrigin(plcDirectory); err != nil {
		return nil, err
	}
	return &RemoteIdentity{plcDirectory, newPublicHTTPClient(5 * time.Second), &net.Resolver{PreferGo: true}}, nil
}
func newPublicHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 2 * time.Second, Resolver: &net.Resolver{PreferGo: true}, Control: func(network, address string, _ syscall.RawConn) error { return checkPublicDial(network, address) }}
	transport := &http.Transport{Proxy: nil, DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 2 * time.Second, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

var excludedIPv6 = []netip.Prefix{netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20")}

func checkPublicDial(network, address string) error {
	if network != "tcp4" && network != "tcp6" {
		return core.ErrDenied
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return core.ErrDenied
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return core.ErrDenied
	}
	ip := net.ParseIP(host)
	if ip == nil || !ssrf.IsPublicIPAddress(ip) {
		return core.ErrDenied
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return core.ErrDenied
	}
	parsed = parsed.Unmap()
	for _, prefix := range excludedIPv6 {
		if prefix.Contains(parsed) {
			return core.ErrDenied
		}
	}
	return nil
}
func publicOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.String() != raw {
		return "", core.ErrInvalid
	}
	host := u.Hostname()
	if host == "" || net.ParseIP(host) != nil || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".test") {
		return "", core.ErrInvalid
	}
	if _, err = syntax.ParseHandle(host); err != nil {
		return "", core.ErrInvalid
	}
	return raw, nil
}
func (r *RemoteIdentity) fetch(ctx context.Context, target string, maximum int64) ([]byte, error) {
	if r == nil || r.client == nil {
		return nil, core.ErrInvalid
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	response, err := r.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusNotFound {
		return nil, core.ErrNotFound
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("public identity HTTP status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || int64(len(body)) > maximum {
		return nil, core.ErrInvalid
	}
	return body, nil
}
func (r *RemoteIdentity) FetchDocument(ctx context.Context, did syntax.DID) ([]byte, error) {
	if r == nil {
		return nil, core.ErrInvalid
	}
	if _, err := syntax.ParseDID(did.String()); err != nil {
		return nil, core.ErrInvalid
	}
	var target string
	switch did.Method() {
	case "plc":
		target = r.plc + "/" + url.PathEscape(did.String())
	case "web":
		parts := strings.Split(did.Identifier(), ":")
		host, err := syntax.ParseHandle(parts[0])
		if err != nil || !host.AllowedTLD() || host.TLD() == "test" {
			return nil, core.ErrInvalid
		}
		target = "https://" + host.String()
		if len(parts) == 1 {
			target += "/.well-known/did.json"
		} else {
			for _, segment := range parts[1:] {
				decoded, e := url.PathUnescape(segment)
				if e != nil || decoded == "" || decoded == "." || decoded == ".." || strings.ContainsAny(decoded, "/\\?#\x00\r\n") {
					return nil, core.ErrInvalid
				}
				target += "/" + url.PathEscape(decoded)
			}
			target += "/did.json"
		}
	default:
		return nil, core.ErrInvalid
	}
	return r.fetch(ctx, target, 256<<10)
}
func (r *RemoteIdentity) ResolveHandle(ctx context.Context, handle syntax.Handle) (syntax.DID, error) {
	h, err := syntax.ParseHandle(handle.String())
	if err != nil || h.Normalize() != handle || !h.AllowedTLD() || h.TLD() == "test" {
		return "", core.ErrInvalid
	}
	if r == nil || r.dns == nil {
		return "", core.ErrInvalid
	}
	values, dnsErr := r.dns.LookupTXT(ctx, "_atproto."+handle.String())
	var found syntax.DID
	for _, value := range values {
		if !strings.HasPrefix(value, "did=") {
			continue
		}
		id, e := syntax.ParseDID(strings.TrimPrefix(value, "did="))
		if e != nil || found != "" {
			return "", core.ErrInvalid
		}
		found = id
	}
	if found != "" {
		return found, nil
	}
	if err = ctx.Err(); err != nil {
		return "", err
	}
	data, err := r.fetch(ctx, "https://"+handle.String()+"/.well-known/atproto-did", 2048)
	if err != nil {
		var dnsFailure *net.DNSError
		if errors.Is(err, core.ErrNotFound) && (dnsErr == nil || errors.As(dnsErr, &dnsFailure) && dnsFailure.IsNotFound) {
			return "", core.ErrNotFound
		}
		return "", errors.Join(dnsErr, err)
	}
	text := strings.TrimSpace(string(data))
	if strings.ContainsAny(text, " \t\r\n") {
		return "", core.ErrInvalid
	}
	id, err := syntax.ParseDID(text)
	if err != nil {
		return "", core.ErrInvalid
	}
	return id, nil
}
