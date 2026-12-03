package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"time"
)

const (
	// DialTimeout bounds a TCP connect to an upstream.
	DialTimeout = 10 * time.Second
	// tlsHandshakeTimeout bounds a TLS handshake, either side.
	tlsHandshakeTimeout = 10 * time.Second
	// responseHeaderTimeout bounds the wait for upstream response headers.
	responseHeaderTimeout = 60 * time.Second
	// requestTimeout bounds a whole broker-originated call (token minting).
	requestTimeout = 30 * time.Second
	// idleConnectionsMax bounds pooled upstream connections.
	idleConnectionsMax = 64
)

// Upstream is how laissez reaches real destinations. TLS verification is
// always on; Roots nil means the system roots.
type Upstream struct {
	Roots *x509.CertPool
	// Resolve maps "host:port" to a dial address. The TLS server name is
	// still the host, so certificate verification is unchanged.
	Resolve map[string]string
}

// Dial connects to addr, applying Resolve.
func (u *Upstream) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if pinned, ok := u.Resolve[addr]; ok {
		addr = pinned
	}
	d := net.Dialer{Timeout: DialTimeout}
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("dial upstream: %w", err)
	}
	return conn, nil
}

// Transport returns an HTTP transport for upstream calls. It never uses a
// proxy from the environment: laissez is the proxy.
func (u *Upstream) Transport() *http.Transport {
	return &http.Transport{
		Proxy:       nil,
		DialContext: u.Dial,
		TLSClientConfig: &tls.Config{
			RootCAs:    u.Roots,
			MinVersion: tls.VersionTLS12,
		},
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		MaxIdleConns:          idleConnectionsMax,
		MaxIdleConnsPerHost:   idleConnectionsMax / 4,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
	}
}

// Client returns an HTTP client for broker-originated calls, such as
// minting, with an overall timeout and no redirects.
func (u *Upstream) Client() *http.Client {
	return &http.Client{
		Transport: u.Transport(),
		Timeout:   requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
