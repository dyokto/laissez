package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/laissez/internal/audit"
	"github.com/dyokto/laissez/internal/destination"
)

// tcpPair returns the two ends of a loopback TCP connection.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := l.Accept()
		accepted <- c
	}()
	dialed, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	other := <-accepted
	if other == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() {
		dialed.Close()
		other.Close()
	})
	return dialed, other
}

// startSplice splices agent <-> upstream through two loopback pairs, as
// tunnel does with the hijacked client and the dialed upstream.
func startSplice(t *testing.T, idle time.Duration) (agent, upstream net.Conn,
	done <-chan bool) {
	t.Helper()
	agent, a := tcpPair(t)
	b, upstream := tcpPair(t)
	result := make(chan bool, 1)
	go func() { result <- splice(a, b, idle) }()
	return agent, upstream, result
}

func TestSpliceClosesIdleTunnel(t *testing.T) {
	agent, upstream, done := startSplice(t, 100*time.Millisecond)
	select {
	case idled := <-done:
		if !idled {
			t.Fatal("splice ended without reporting the idle timeout")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("idle tunnel was not closed")
	}
	for name, c := range map[string]net.Conn{"agent": agent, "upstream": upstream} {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if n, err := c.Read(make([]byte, 1)); err == nil {
			t.Errorf("%s side still open after idle timeout (read %d bytes)", name, n)
		} else if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
			t.Errorf("%s side not closed after idle timeout", name)
		}
	}
}

func TestSpliceOneWayTrafficIsNotIdle(t *testing.T) {
	const idle = 150 * time.Millisecond
	agent, upstream, done := startSplice(t, idle)
	// The upstream streams for four idle periods while the agent sends
	// nothing. The silent direction must not close the tunnel.
	for range 12 {
		if _, err := upstream.Write([]byte{'x'}); err != nil {
			t.Fatalf("upstream write failed while streaming: %v", err)
		}
		_ = agent.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.ReadFull(agent, make([]byte, 1)); err != nil {
			t.Fatalf("agent read failed while streaming: %v", err)
		}
		select {
		case <-done:
			t.Fatal("tunnel closed while bytes were still moving")
		case <-time.After(idle / 3):
		}
	}
	select {
	case idled := <-done:
		if !idled {
			t.Fatal("splice ended without reporting the idle timeout")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tunnel was not closed once traffic stopped")
	}
}

func TestSpliceHalfCloseIsNotIdle(t *testing.T) {
	agent, upstream, done := startSplice(t, 5*time.Second)
	if _, err := agent.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := agent.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(upstream)
	if err != nil || string(got) != "ping" {
		t.Fatalf("upstream read %q, %v", got, err)
	}
	if _, err := upstream.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	upstream.Close()
	got, err = io.ReadAll(agent)
	if err != nil || string(got) != "pong" {
		t.Fatalf("agent read %q, %v", got, err)
	}
	select {
	case idled := <-done:
		if idled {
			t.Fatal("a closed tunnel was reported as idle")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("splice did not end after both sides closed")
	}
}

func TestSpliceClosesTunnelToPeerThatStopsReading(t *testing.T) {
	const idle = 200 * time.Millisecond
	agent, upstream, done := startSplice(t, idle)
	// The upstream floods the agent, which never reads. The agent keeps
	// sending, so only the stalled write can end the tunnel.
	go func() { _, _ = io.Copy(io.Discard, upstream) }()
	go func() {
		chunk := make([]byte, 64<<10)
		for {
			if _, err := upstream.Write(chunk); err != nil {
				return
			}
		}
	}()
	tick := time.NewTicker(idle / 4)
	defer tick.Stop()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case idled := <-done:
			if !idled {
				t.Fatal("splice ended without reporting the stall")
			}
			return
		case <-tick.C:
			_, _ = agent.Write([]byte{'x'})
		case <-deadline:
			t.Fatal("tunnel to a peer that stopped reading was not closed")
		}
	}
}

func TestSpliceEndsAtIdentityDeadline(t *testing.T) {
	agent, a := tcpPair(t)
	b, upstream := tcpPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	done := make(chan bool, 1)
	go func() { done <- spliceUntil(ctx, a, b) }()
	select {
	case idle := <-done:
		if idle || ctx.Err() != context.DeadlineExceeded {
			t.Fatalf("idle=%v context=%v", idle, ctx.Err())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("deadline did not close tunnel")
	}
	for _, peer := range []net.Conn{agent, upstream} {
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("peer read: %v", err)
		}
	}
}

func TestTunnelDeniesIdentityExpiredBeforeAllow(t *testing.T) {
	var log bytes.Buffer
	p := &Proxy{opts: Options{
		Upstream: &Upstream{},
		Audit:    audit.New(&log, time.Now),
		Log:      slog.New(slog.DiscardHandler),
	}}
	dest, err := destination.ParseConnectTarget("pypi.org:443")
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodConnect, "pypi.org:443", nil)
	p.tunnel(w, r, audit.Event{Method: http.MethodConnect}, dest, time.Now().Add(-time.Second))
	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", w.Code)
	}
	if !strings.Contains(log.String(), `"decision":"deny"`) ||
		!strings.Contains(log.String(), `"reason":"tunnel authorization expired"`) {
		t.Fatalf("audit: %s", log.String())
	}
}
