package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dyokto/laissez/internal/audit"
	"github.com/dyokto/laissez/internal/destination"
)

// spliceBufferSize is the copy buffer for each direction of a tunnel.
const spliceBufferSize = 32 << 10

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
	if splice(client, upstream, tunnelIdleTimeout) {
		p.opts.Log.Info("tunnel closed after idle timeout", "destination", dest.String(),
			"agent", event.Agent, "idle", tunnelIdleTimeout)
	}
}

// splice copies both directions until both are done, half-closing each
// side when its source ends. If no byte moves in either direction for
// idle, or one side reads nothing it is sent for idle, both connections
// are closed and splice reports true. Traffic in one direction keeps the
// other direction open: a download with nothing sent back is not idle.
func splice(a, b net.Conn, idle time.Duration) bool {
	var last atomic.Int64
	touch := func() { last.Store(time.Now().UnixNano()) }
	touch()
	var idled atomic.Bool
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = a.Close()
			_ = b.Close()
		})
	}
	copyHalf := func(dst, src net.Conn) {
		buf := make([]byte, spliceBufferSize)
		for {
			_ = src.SetReadDeadline(time.Unix(0, last.Load()).Add(idle))
			n, err := src.Read(buf)
			if n > 0 {
				touch()
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					// The other side is gone, or has read nothing for idle.
					if ne, ok := errors.AsType[net.Error](werr); ok && ne.Timeout() {
						idled.Store(true)
					}
					closeBoth()
					return
				}
				touch()
			}
			if err == nil {
				continue
			}
			if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
				if time.Since(time.Unix(0, last.Load())) < idle {
					continue
				}
				idled.Store(true)
				closeBoth()
				return
			}
			break
		}
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { copyHalf(a, b) })
	wg.Go(func() { copyHalf(b, a) })
	wg.Wait()
	closeBoth()
	return idled.Load()
}
