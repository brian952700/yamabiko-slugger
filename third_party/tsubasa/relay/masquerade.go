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

// prefixConn replays pre-read bytes before reading from the underlying net.Conn,
// and signals done when closed so a single-connection HTTP server exits cleanly.
type prefixConn struct {
	net.Conn
	pre  []byte
	done chan struct{}
	once sync.Once
}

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
	if err != nil || target.Scheme == "" || target.Host == "" {
		return nil
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
		},
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   8 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			MaxIdleConns:          16,
			IdleConnTimeout:       30 * time.Second,
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	masqProxies[rawURL] = rp
	return rp
}

// serveMasquerade hands a non-tsubasa TCP/TLS connection (with its already-read
// prefix bytes) to an HTTP/1.1 reverse proxy targeting s.cfg.TCPMasquerade.
func (s *StreamServer) serveMasquerade(ctx context.Context, conn net.Conn, pre []byte) {
	proxy := getMasqueradeProxy(s.cfg.TCPMasquerade)
	if proxy == nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	done := make(chan struct{})
	pc := &prefixConn{Conn: conn, pre: pre, done: done}
	ln := &singleConnListener{conn: pc, done: done, ctx: ctx, addr: conn.LocalAddr()}
	srv := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       15 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	_ = srv.Serve(ln)
}
