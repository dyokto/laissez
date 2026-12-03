package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"

	"github.com/dyokto/laissez/internal/audit"
	"github.com/dyokto/laissez/internal/destination"
)

// tunnel splices an allowed CONNECT to its destination. The upstream is
// dialed before the 200 is sent, so an unreachable host is a 502, not an
// open tunnel that closes at once.
func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request, event audit.Event,
	dest destination.Destination) {
	ctx, cancel := context.WithTimeout(r.Context(), DialTimeout)
	upstream, err := p.opts.Upstream.Dial(ctx, "tcp", dest.String())
	cancel()
	if err != nil {
		p.opts.Log.Warn("tunnel dial failed", "destination", dest.String(), "error", err)
		event.Decision = audit.DecisionError
		event.Status = http.StatusBadGateway
		event.Reason = "upstream unreachable"
		p.record(event)
		http.Error(w, "upstream unreachable", http.StatusBadGateway)
		return
	}
	client := p.allowConnect(w, event, "tunnel")
	if client == nil {
		_ = upstream.Close()
		return
	}
	// Shutting the server down cancels the request context and closes the
	// tunnel.
	stop := context.AfterFunc(r.Context(), func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stop()
	splice(client, upstream)
}

// splice copies both directions until both are done, half-closing each
// side when its source ends.
func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	wg.Add(2)
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
