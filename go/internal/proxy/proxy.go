// Package proxy: the Q-SLIMS front door. our own, so the one thing facing the
// network is small and does exactly this:
//
//   - terminates TLS 1.3 with X25519MLKEM768 and NOTHING else (transport.Check
//     re-verifies after the handshake, belt and braces)
//   - per-IP and total connection caps, handshake deadline
//   - routes by ALPN: "qslims/1" → the node protocol (in process);
//     "h2" or "http/1.1" → built-in public /qslims/... broadcast endpoints first,
//     then an optional upstream via httputil.ReverseProxy, with hardening headers
//     and X-Forwarded-* rewritten (never trusted from clients)
//
// anything else is closed without a word.
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"qslims/internal/transport"
)

type Config struct {
	TLS              *tls.Config // from transport.ServerTLS
	Node             func(c *tls.Conn, info transport.TLSInfo)
	Upstream         *url.URL     // optional HTTP upstream
	Broadcast        http.Handler // built-in public /qslims/... endpoints (nil = reserved, 404)
	MaxPerIP         int          // default 16
	MaxTotal         int          // default 1024
	HandshakeTimeout time.Duration
	Log              func(format string, args ...any)
}

type Proxy struct {
	c     Config
	mu    sync.Mutex
	perIP map[string]int
	total int
	http  *http.Server
	hconn chan net.Conn
	owned sync.Map // *tls.Conn → release func, for conns handed to http.Server
	live  sync.Map // every raw conn we hold, closed on Close
	done  chan struct{}
	once  sync.Once
	wg    sync.WaitGroup

	Stats struct {
		sync.Mutex
		Accepted, Refused, NotPQ, Node, HTTP int
	}
}

func New(c Config) *Proxy {
	if c.MaxPerIP == 0 {
		c.MaxPerIP = 16
	}
	if c.MaxTotal == 0 {
		c.MaxTotal = 1024
	}
	if c.HandshakeTimeout == 0 {
		c.HandshakeTimeout = 10 * time.Second
	}
	if c.Log == nil {
		c.Log = func(string, ...any) {}
	}
	cfg := c.TLS.Clone()
	cfg.NextProtos = []string{"qslims/1"}
	c.TLS = cfg
	p := &Proxy{perIP: map[string]int{}, done: make(chan struct{})}
	p.c = c
	if c.Upstream != nil || c.Broadcast != nil {
		cfg.NextProtos = append(cfg.NextProtos, "h2", "http/1.1")
		p.hconn = make(chan net.Conn)
		protos := new(http.Protocols)
		protos.SetHTTP1(true)
		protos.SetHTTP2(true)
		p.http = &http.Server{Handler: p.front(), ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10, Protocols: protos,
			ConnState: func(nc net.Conn, s http.ConnState) {
				if s == http.StateClosed || s == http.StateHijacked {
					if f, ok := p.owned.LoadAndDelete(nc); ok {
						f.(func())()
					}
				}
			}}
		go p.http.Serve(chanListener{p})
	}
	return p
}

// front is the HTTP-side entry point: hardening headers on every response,
// built-in /qslims/... broadcast endpoints reserved ahead of the optional
// upstream, and the upstream ReverseProxy for everything else.
func (p *Proxy) front() http.Handler {
	var up http.Handler
	if p.c.Upstream != nil {
		rp := &httputil.ReverseProxy{
			Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(p.c.Upstream)
				r.Out.Header.Del("Forwarded")
				r.SetXForwarded() // replaces anything the client sent
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				p.c.Log("proxy: upstream: %v", err)
				http.Error(w, "upstream unavailable", http.StatusBadGateway)
			},
		}
		up = rp
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		path := r.URL.Path
		if path == "/qslims" || strings.HasPrefix(path, "/qslims/") {
			if p.c.Broadcast != nil {
				p.c.Broadcast.ServeHTTP(w, r)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		if up == nil {
			http.NotFound(w, r)
			return
		}
		up.ServeHTTP(w, r)
	})
}

func (p *Proxy) admit(ip string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.total >= p.c.MaxTotal || p.perIP[ip] >= p.c.MaxPerIP {
		return false
	}
	p.total++
	p.perIP[ip]++
	return true
}

func (p *Proxy) release(ip string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.total--
	if p.perIP[ip]--; p.perIP[ip] <= 0 {
		delete(p.perIP, ip)
	}
}

func (p *Proxy) count(f func()) {
	p.Stats.Lock()
	f()
	p.Stats.Unlock()
}

// Serve accepts on ln (plain TCP; TLS happens here) until Close.
func (p *Proxy) Serve(ln net.Listener) error {
	go func() { <-p.done; ln.Close() }()
	for {
		raw, err := ln.Accept()
		if err != nil {
			select {
			case <-p.done:
				return nil
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		ip, _, _ := net.SplitHostPort(raw.RemoteAddr().String())
		if !p.admit(ip) {
			p.count(func() { p.Stats.Refused++ })
			raw.Close()
			continue
		}
		p.wg.Add(1)
		p.live.Store(raw, struct{}{})
		go func() {
			defer p.wg.Done()
			defer p.live.Delete(raw)
			p.handle(raw, ip)
		}()
	}
}

func (p *Proxy) handle(raw net.Conn, ip string) {
	httpOwned := false
	defer func() {
		if !httpOwned {
			raw.Close()
			p.release(ip)
		}
	}()
	c := tls.Server(raw, p.c.TLS)
	ctx, cancel := context.WithTimeout(context.Background(), p.c.HandshakeTimeout)
	err := c.HandshakeContext(ctx)
	cancel()
	if err != nil {
		p.count(func() { p.Stats.NotPQ++ })
		p.c.Log("proxy: %s: handshake refused: %v", ip, err)
		return
	}
	st := c.ConnectionState()
	info, err := transport.Check(st)
	if err != nil {
		p.count(func() { p.Stats.NotPQ++ })
		p.c.Log("proxy: %s: %v", ip, err)
		return
	}
	if info.CertAlg == "" && len(p.c.TLS.Certificates) > 0 && p.c.TLS.Certificates[0].Leaf != nil {
		info.CertAlg = p.c.TLS.Certificates[0].Leaf.PublicKeyAlgorithm.String() // ours, as presented
	}
	p.count(func() { p.Stats.Accepted++ })
	switch st.NegotiatedProtocol {
	case "qslims/1":
		if p.c.Node == nil {
			return
		}
		p.count(func() { p.Stats.Node++ })
		p.c.Node(c, info)
		c.Close()
	case "http/1.1", "h2":
		if p.hconn == nil {
			return
		}
		p.count(func() { p.Stats.HTTP++ })
		httpOwned = true
		// hand over the *tls.Conn itself so http.Server sees r.TLS
		p.owned.Store(c, func() { raw.Close(); p.release(ip) })
		select {
		case p.hconn <- c:
		case <-p.done:
			if f, ok := p.owned.LoadAndDelete(c); ok {
				f.(func())()
			}
		}
	default:
		// no ALPN: not one of ours
	}
}

// Close stops accepting and waits for node handlers to return.
func (p *Proxy) Close() {
	p.once.Do(func() {
		close(p.done)
		if p.http != nil {
			p.http.Close()
		}
		p.live.Range(func(k, _ any) bool { k.(net.Conn).Close(); return true })
	})
	p.wg.Wait()
}

// chanListener feeds already-TLS'd conns to http.Server.
type chanListener struct{ p *Proxy }

func (l chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.p.hconn:
		return c, nil
	case <-l.p.done:
		return nil, net.ErrClosed
	}
}
func (l chanListener) Close() error   { return nil }
func (l chanListener) Addr() net.Addr { return &net.TCPAddr{} }
