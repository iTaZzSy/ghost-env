package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iTaZzSy/ghost-env/internal/certs"
	"github.com/iTaZzSy/ghost-env/internal/vault"
)

const maxInspectBodyBytes = 10 * 1024 * 1024 // 10 MiB

// EventKind categorizes proxy audit outcomes.
type EventKind string

const (
	EventAllowedSwap EventKind = "allowed_swap"
	EventBlockedLeak EventKind = "blocked_leak"
	EventPassthrough EventKind = "passthrough"
)

// Event captures a single inspected outbound request.
type Event struct {
	Timestamp time.Time `json:"timestamp"`
	Kind      EventKind `json:"kind"`
	Method    string    `json:"method"`
	Host      string    `json:"host"`
	Path      string    `json:"path"`
	Variable  string    `json:"variable,omitempty"`
	Location  string    `json:"location,omitempty"` // query | header | body
}

// Stats summarizes all proxy activity during a session.
type Stats struct {
	TotalRequests int     `json:"total_requests"`
	AllowedSwaps  int     `json:"allowed_swaps"`
	BlockedLeaks  int     `json:"blocked_leaks"`
	Events        []Event `json:"events"`
}

// Options configures a Proxy instance.
type Options struct {
	Vault       *vault.Vault
	CA          *certs.CA
	UpstreamTLS *tls.Config // Optional; nil uses system root CAs.
	OnEvent     func(Event)
}

// Proxy is a local HTTP and HTTPS MITM proxy that swaps ghost tokens for real
// secrets only when destined for allowlisted hosts, blocking all exfiltration attempts.
type Proxy struct {
	vault       *vault.Vault
	ca          *certs.CA
	transport   *http.Transport
	upstreamTLS *tls.Config
	onEvent     func(Event)

	listener net.Listener
	server   *http.Server

	mu    sync.Mutex
	stats Stats
}

// New creates and starts a local proxy bound to 127.0.0.1 on an ephemeral port.
func New(opts Options) (*Proxy, error) {
	if opts.Vault == nil {
		return nil, errors.New("vault is required")
	}
	if opts.CA == nil {
		return nil, errors.New("CA is required")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen proxy: %w", err)
	}

	transport := &http.Transport{
		Proxy:                 nil, // Never loop back through HTTP_PROXY/HTTPS_PROXY.
		TLSClientConfig:       opts.UpstreamTLS,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          64,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}

	p := &Proxy{
		vault:       opts.Vault,
		ca:          opts.CA,
		transport:   transport,
		upstreamTLS: opts.UpstreamTLS,
		onEvent:     opts.OnEvent,
		listener:    ln,
	}

	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 30 * time.Second,
	}

	go func() {
		_ = p.server.Serve(ln)
	}()

	return p, nil
}

// Addr returns the proxy listen address (e.g., "127.0.0.1:54321").
func (p *Proxy) Addr() string {
	return p.listener.Addr().String()
}

// URL returns the full HTTP proxy URL (e.g., "http://127.0.0.1:54321").
func (p *Proxy) URL() string {
	return "http://" + p.Addr()
}

// Close shuts down the proxy server and closes idle upstream connections.
func (p *Proxy) Close(ctx context.Context) error {
	p.transport.CloseIdleConnections()
	return p.server.Shutdown(ctx)
}

// Stats returns a thread-safe snapshot of recorded proxy events.
func (p *Proxy) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	cp := p.stats
	cp.Events = append([]Event(nil), p.stats.Events...)
	return cp
}

func (p *Proxy) recordEvent(ev Event) {
	ev.Timestamp = time.Now().UTC()
	p.mu.Lock()
	p.stats.TotalRequests++
	switch ev.Kind {
	case EventAllowedSwap:
		p.stats.AllowedSwaps++
	case EventBlockedLeak:
		p.stats.BlockedLeaks++
	}
	p.stats.Events = append(p.stats.Events, ev)
	p.mu.Unlock()

	if p.onEvent != nil {
		p.onEvent(ev)
	}
}

// ServeHTTP handles both standard HTTP proxy requests and HTTPS CONNECT tunnels.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	targetHost := r.Host
	if targetHost == "" {
		targetHost = r.URL.Host
	}
	if r.URL.Scheme == "" {
		r.URL.Scheme = "http"
	}
	if r.URL.Host == "" {
		r.URL.Host = targetHost
	}

	outReq, swapped, blocked, err := p.inspectAndRewriteRequest(r, targetHost)
	if err != nil {
		http.Error(w, "ghost-env proxy error: "+err.Error(), http.StatusBadRequest)
		return
	}
	if blocked != nil {
		p.recordEvent(Event{
			Kind:     EventBlockedLeak,
			Method:   r.Method,
			Host:     targetHost,
			Path:     r.URL.Path,
			Variable: blocked.Entry.Env,
			Location: blocked.Location,
		})
		writeBlockedHTTPResponse(w, blocked.Entry.Env, targetHost, blocked.Location)
		return
	}

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "upstream request failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if len(swapped) > 0 {
		p.recordEvent(Event{
			Kind:     EventAllowedSwap,
			Method:   r.Method,
			Host:     targetHost,
			Path:     r.URL.Path,
			Variable: strings.Join(swapped, ","),
		})
	} else {
		p.recordEvent(Event{
			Kind:   EventPassthrough,
			Method: r.Method,
			Host:   targetHost,
			Path:   r.URL.Path,
		})
	}

	p.copyHTTPResponse(w, resp)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	connectHost := r.Host
	if connectHost == "" {
		connectHost = r.URL.Host
	}
	if !strings.Contains(connectHost, ":") {
		connectHost += ":443"
	}

	cert, err := p.ca.CertForHost(connectHost)
	if err != nil {
		http.Error(w, "certificate generation failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	rawConn, _, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, "hijack failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	if _, err := io.WriteString(rawConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = rawConn.Close()
		return
	}

	tlsConn := tls.Server(rawConn, &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return
	}
	defer tlsConn.Close()

	p.serveMitmTunnel(tlsConn, connectHost)
}

func (p *Proxy) serveMitmTunnel(clientConn net.Conn, connectAddr string) {
	reader := bufio.NewReader(clientConn)

	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}

		targetHost := req.Host
		if targetHost == "" {
			targetHost = connectAddr
		}
		req.URL.Scheme = "https"
		req.URL.Host = connectAddr

		outReq, swapped, blocked, err := p.inspectAndRewriteRequest(req, targetHost)
		if err != nil {
			_ = req.Body.Close()
			resp := newJSONResponse(http.StatusBadRequest, map[string]string{
				"error": "ghost-env failed to inspect request: " + err.Error(),
			})
			_ = resp.Write(clientConn)
			return
		}

		if blocked != nil {
			_ = req.Body.Close()
			p.recordEvent(Event{
				Kind:     EventBlockedLeak,
				Method:   req.Method,
				Host:     targetHost,
				Path:     req.URL.Path,
				Variable: blocked.Entry.Env,
				Location: blocked.Location,
			})
			resp := blockedResponse(blocked.Entry.Env, targetHost, blocked.Location)
			_ = resp.Write(clientConn)
			if req.Close {
				return
			}
			continue
		}

		// Handle WebSocket upgrades cleanly after verifying there is no leaked ghost token.
		if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
			if len(swapped) > 0 {
				p.recordEvent(Event{
					Kind:     EventAllowedSwap,
					Method:   req.Method,
					Host:     targetHost,
					Path:     req.URL.Path,
					Variable: strings.Join(swapped, ","),
				})
			}
			p.proxyRawUpgrade(clientConn, reader, outReq, connectAddr)
			return
		}

		resp, err := p.transport.RoundTrip(outReq)
		if err != nil {
			errResp := newJSONResponse(http.StatusBadGateway, map[string]string{
				"error": "ghost-env upstream error: " + err.Error(),
			})
			_ = errResp.Write(clientConn)
			return
		}

		if len(swapped) > 0 {
			p.recordEvent(Event{
				Kind:     EventAllowedSwap,
				Method:   req.Method,
				Host:     targetHost,
				Path:     req.URL.Path,
				Variable: strings.Join(swapped, ","),
			})
		} else {
			p.recordEvent(Event{
				Kind:   EventPassthrough,
				Method: req.Method,
				Host:   targetHost,
				Path:   req.URL.Path,
			})
		}

		writeErr := p.writeMitmResponse(clientConn, resp)
		_ = resp.Body.Close()
		if writeErr != nil || req.Close || resp.Close {
			return
		}
	}
}

func (p *Proxy) proxyRawUpgrade(clientConn net.Conn, buffered *bufio.Reader, req *http.Request, connectAddr string) {
	dialer := &tls.Dialer{Config: p.upstreamTLS}
	upConn, err := dialer.Dial("tcp", connectAddr)
	if err != nil {
		_ = newJSONResponse(http.StatusBadGateway, map[string]string{
			"error": "websocket upstream dial failed: " + err.Error(),
		}).Write(clientConn)
		return
	}
	defer upConn.Close()

	if err := req.Write(upConn); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, buffered)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
	}()
	wg.Wait()
}

type blockedDetail struct {
	Entry    *vault.SecretEntry
	Location string
}

func (p *Proxy) inspectAndRewriteRequest(r *http.Request, targetHost string) (*http.Request, []string, *blockedDetail, error) {
	outReq := r.Clone(r.Context())
	// Preserve RequestURI-free outbound formatting required by http.Transport.
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)

	var swappedAll []string
	seenVars := make(map[string]struct{})
	addSwapped := func(vars []string) {
		for _, v := range vars {
			if _, ok := seenVars[v]; !ok {
				seenVars[v] = struct{}{}
				swappedAll = append(swappedAll, v)
			}
		}
	}

	// 1. Inspect URL query parameters.
	if outReq.URL.RawQuery != "" {
		res := p.vault.InspectAndSwap(outReq.URL.RawQuery, targetHost)
		if res.BlockedEntry != nil {
			return nil, nil, &blockedDetail{Entry: res.BlockedEntry, Location: "query"}, nil
		}
		outReq.URL.RawQuery = res.Output
		addSwapped(res.SwappedVars)
	}

	// 2. Inspect headers (Authorization, x-api-key, custom headers, etc.).
	for name, values := range outReq.Header {
		for i, val := range values {
			res := p.vault.InspectAndSwap(val, targetHost)
			if res.BlockedEntry != nil {
				return nil, nil, &blockedDetail{Entry: res.BlockedEntry, Location: "header:" + name}, nil
			}
			values[i] = res.Output
			addSwapped(res.SwappedVars)
		}
	}

	// 3. Inspect body up to maxInspectBodyBytes.
	if r.Body != nil && r.Body != http.NoBody {
		limited := io.LimitReader(r.Body, maxInspectBodyBytes+1)
		bodyBytes, err := io.ReadAll(limited)
		if err != nil {
			return nil, nil, nil, err
		}
		if len(bodyBytes) > maxInspectBodyBytes {
			// Reconstruct full stream if payload exceeds inspection cap.
			outReq.Body = struct {
				io.Reader
				io.Closer
			}{
				Reader: io.MultiReader(bytes.NewReader(bodyBytes), r.Body),
				Closer: r.Body,
			}
		} else if len(bodyBytes) > 0 {
			_ = r.Body.Close()
			res := p.vault.InspectAndSwap(string(bodyBytes), targetHost)
			if res.BlockedEntry != nil {
				return nil, nil, &blockedDetail{Entry: res.BlockedEntry, Location: "body"}, nil
			}
			rewritten := []byte(res.Output)
			outReq.Body = io.NopCloser(bytes.NewReader(rewritten))
			outReq.ContentLength = int64(len(rewritten))
			outReq.Header.Set("Content-Length", strconv.Itoa(len(rewritten)))
			addSwapped(res.SwappedVars)
		}
	}

	return outReq, swappedAll, nil, nil
}

func (p *Proxy) copyHTTPResponse(w http.ResponseWriter, resp *http.Response) {
	scrubResponseHeaders(p.vault, resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)

	if isStreamingContentType(resp.Header.Get("Content-Type")) {
		flusher, canFlush := w.(http.Flusher)
		buf := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				scrubbed, _ := p.vault.ScrubRealSecrets(string(buf[:n]))
				_, _ = io.WriteString(w, scrubbed)
				if canFlush {
					flusher.Flush()
				}
			}
			if err != nil {
				break
			}
		}
		return
	}

	if isTextContentType(resp.Header.Get("Content-Type")) {
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxInspectBodyBytes))
		if err == nil {
			scrubbed, _ := p.vault.ScrubRealSecrets(string(body))
			_, _ = io.WriteString(w, scrubbed)
			return
		}
	}
	_, _ = io.Copy(w, resp.Body)
}

func (p *Proxy) writeMitmResponse(conn net.Conn, resp *http.Response) error {
	scrubResponseHeaders(p.vault, resp.Header)

	if isStreamingContentType(resp.Header.Get("Content-Type")) {
		// Write status and headers directly, then stream chunks immediately without waiting for EOF.
		if _, err := fmt.Fprintf(conn, "HTTP/%d.%d %s\r\n", resp.ProtoMajor, resp.ProtoMinor, resp.Status); err != nil {
			return err
		}
		resp.Header.Del("Content-Length")
		resp.Header.Set("Transfer-Encoding", "chunked")
		if err := resp.Header.Write(conn); err != nil {
			return err
		}
		if _, err := io.WriteString(conn, "\r\n"); err != nil {
			return err
		}

		buf := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				scrubbed, _ := p.vault.ScrubRealSecrets(string(buf[:n]))
				if _, werr := fmt.Fprintf(conn, "%x\r\n%s\r\n", len(scrubbed), scrubbed); werr != nil {
					return werr
				}
			}
			if err != nil {
				if err == io.EOF {
					_, werr := io.WriteString(conn, "0\r\n\r\n")
					return werr
				}
				return err
			}
		}
	}

	if isTextContentType(resp.Header.Get("Content-Type")) {
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxInspectBodyBytes))
		if err == nil {
			scrubbed, _ := p.vault.ScrubRealSecrets(string(body))
			resp.Body = io.NopCloser(strings.NewReader(scrubbed))
			resp.ContentLength = int64(len(scrubbed))
			resp.Header.Set("Content-Length", strconv.Itoa(len(scrubbed)))
			resp.Header.Del("Transfer-Encoding")
		}
	}

	return resp.Write(conn)
}

func scrubResponseHeaders(v *vault.Vault, h http.Header) {
	for _, vals := range h {
		for i, val := range vals {
			scrubbed, _ := v.ScrubRealSecrets(val)
			vals[i] = scrubbed
		}
	}
}

func stripHopByHopHeaders(h http.Header) {
	h.Del("Proxy-Connection")
	h.Del("Proxy-Authenticate")
	h.Del("Proxy-Authorization")
}

func isStreamingContentType(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.Contains(ct, "text/event-stream") || strings.Contains(ct, "application/x-ndjson")
}

func isTextContentType(ct string) bool {
	if ct == "" {
		return true
	}
	ct = strings.ToLower(ct)
	return strings.Contains(ct, "text/") ||
		strings.Contains(ct, "application/json") ||
		strings.Contains(ct, "application/xml") ||
		strings.Contains(ct, "application/x-www-form-urlencoded")
}

func blockedResponse(envName, host, location string) *http.Response {
	return newJSONResponse(http.StatusForbidden, map[string]string{
		"error":        "ghost-env blocked potential secret exfiltration",
		"variable":     envName,
		"blocked_host": host,
		"location":     location,
	})
}

func newJSONResponse(status int, payload any) *http.Response {
	data, _ := json.Marshal(payload)
	hdr := make(http.Header)
	hdr.Set("Content-Type", "application/json")
	hdr.Set("Content-Length", strconv.Itoa(len(data)))
	if status == http.StatusForbidden {
		hdr.Set("X-Ghost-Env-Blocked", "true")
	}
	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(data)),
		ContentLength: int64(len(data)),
	}
}

func writeBlockedHTTPResponse(w http.ResponseWriter, envName, host, location string) {
	data, _ := json.Marshal(map[string]string{
		"error":        "ghost-env blocked potential secret exfiltration",
		"variable":     envName,
		"blocked_host": host,
		"location":     location,
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Ghost-Env-Blocked", "true")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(data)
}
