// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"time"
)

const (
	masqueradeMaxConcurrent  = 64
	masqueradeConnTimeout    = 30 * time.Second
	masqueradeReadTimeout    = 10 * time.Second
	masqueradeWriteTimeout   = 15 * time.Second
	masqueradeIdleTimeout    = 10 * time.Second
	masqueradeMaxHeaderBytes = 8 << 10
	masqueradeMaxReqBody     = 64 << 10
)

var (
	masqSemMu     sync.RWMutex
	masqueradeSem = make(chan struct{}, masqueradeMaxConcurrent)
)

func acquireMasqueradeSlot() (func(), bool) {
	masqSemMu.RLock()
	sem := masqueradeSem
	masqSemMu.RUnlock()
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, true
	default:
		return nil, false
	}
}

// prefixConn replays pre-read bytes before reading from the underlying net.Conn,
// clamps deadlines to hardDeadline so http.Server cannot extend a probe beyond
// the connection budget, and signals done when closed so a single-connection
// HTTP server exits cleanly.
type prefixConn struct {
	net.Conn
	pre          []byte
	done         chan struct{}
	once         sync.Once
	hardDeadline time.Time
}

func (c *prefixConn) clamp(t time.Time) time.Time {
	if c.hardDeadline.IsZero() {
		return t
	}
	if t.IsZero() || t.After(c.hardDeadline) {
		return c.hardDeadline
	}
	return t
}

func (c *prefixConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(c.clamp(t)) }
func (c *prefixConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(c.clamp(t)) }
func (c *prefixConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(c.clamp(t)) }

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(p, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *prefixConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

// singleConnListener yields one net.Conn to http.Server.Serve and then blocks
// until that connection closes (or ctx cancels), so Serve stays alive for the
// full lifetime of the proxied HTTP/1.1 connection.
type singleConnListener struct {
	mu   sync.Mutex
	conn net.Conn
	done <-chan struct{}
	ctx  context.Context
	addr net.Addr
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.conn
	l.conn = nil
	l.mu.Unlock()
	if c != nil {
		return c, nil
	}
	select {
	case <-l.done:
	case <-l.ctx.Done():
	}
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return l.addr }

var (
	masqCacheMu sync.Mutex
	masqProxies = make(map[string]*httputil.ReverseProxy)
)

func getMasqueradeProxy(rawURL string) *httputil.ReverseProxy {
	masqCacheMu.Lock()
	defer masqCacheMu.Unlock()
	if p, ok := masqProxies[rawURL]; ok {
		return p
	}
	target, err := url.Parse(rawURL)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
		return nil
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
		},
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 8 * time.Second,
			MaxConnsPerHost:       masqueradeMaxConcurrent,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       15 * time.Second,
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	masqProxies[rawURL] = rp
	return rp
}

// serveMasquerade hands a non-tsubasa TCP/TLS connection (with its already-read
// prefix bytes) to a bounded HTTP/1.1 reverse proxy targeting s.cfg.TCPMasquerade.
// Concurrency and connection lifetimes are strictly capped so unauthenticated
// probes cannot abuse outbound bandwidth or exhaust file descriptors.
func (s *StreamServer) serveMasquerade(ctx context.Context, conn net.Conn, pre []byte) {
	proxy := getMasqueradeProxy(s.cfg.TCPMasquerade)
	if proxy == nil {
		return
	}
	release, ok := acquireMasqueradeSlot()
	if !ok {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		var discard [4096]byte
		_, _ = conn.Read(discard[:])
		_ = conn.Close()
		return
	}
	defer release()

	masqCtx, cancel := context.WithTimeout(ctx, masqueradeConnTimeout)
	defer cancel()

	hardDeadline := time.Now().Add(masqueradeConnTimeout)
	done := make(chan struct{})
	pc := &prefixConn{Conn: conn, pre: pre, done: done, hardDeadline: hardDeadline}
	_ = pc.SetDeadline(hardDeadline)
	stopClose := context.AfterFunc(masqCtx, func() { _ = pc.Close() })
	defer stopClose()

	ln := &singleConnListener{conn: pc, done: done, ctx: masqCtx, addr: conn.LocalAddr()}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, masqueradeMaxReqBody)
		proxy.ServeHTTP(w, r)
	})
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: masqueradeReadTimeout,
		ReadTimeout:       masqueradeReadTimeout,
		WriteTimeout:      masqueradeWriteTimeout,
		IdleTimeout:       masqueradeIdleTimeout,
		MaxHeaderBytes:    masqueradeMaxHeaderBytes,
		BaseContext:       func(net.Listener) context.Context { return masqCtx },
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	srv.SetKeepAlivesEnabled(false)
	defer func() {
		_ = pc.Close()
		_ = srv.Close()
	}()
	_ = srv.Serve(ln)
}
