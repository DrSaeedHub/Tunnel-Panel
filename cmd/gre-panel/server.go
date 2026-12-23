package main

import (
	"bufio"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

func serveHTTP(server *http.Server, listener net.Listener, certificate *tls.Certificate, httpEnabled bool) error {
	if certificate == nil {
		if !httpEnabled {
			return errors.New("HTTP cannot be disabled unless HTTPS is enabled")
		}
		return server.Serve(listener)
	}
	server.TLSConfig = &tls.Config{
		Certificates: []tls.Certificate{*certificate},
		MinVersion:   tls.VersionTLS12,
	}
	if !httpEnabled {
		handler := server.Handler
		server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil {
				http.Error(w, "HTTPS is required; HTTP access is disabled.", http.StatusUpgradeRequired)
				return
			}
			handler.ServeHTTP(w, r)
		})
	}
	return server.Serve(newHTTPAndTLSListener(listener, server.TLSConfig))
}

// newHTTPAndTLSListener serves cleartext HTTP and HTTPS on the same socket.
// TLS is selected by the first byte of the connection; the buffered reader
// preserves the bytes consumed while identifying the protocol.
func newHTTPAndTLSListener(listener net.Listener, config *tls.Config) net.Listener {
	out := &httpAndTLSListener{
		Listener: listener,
		config:   config,
		incoming: make(chan net.Conn),
		done:     make(chan struct{}),
		slots:    make(chan struct{}, 32),
	}
	go out.acceptLoop()
	return out
}

type httpAndTLSListener struct {
	net.Listener
	config *tls.Config

	incoming chan net.Conn
	done     chan struct{}
	slots    chan struct{}

	closeOnce sync.Once
	errMu     sync.Mutex
	acceptErr error
}

func (l *httpAndTLSListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.incoming:
		select {
		case <-l.done:
			_ = conn.Close()
			return nil, l.error()
		default:
			return conn, nil
		}
	case <-l.done:
		return nil, l.error()
	}
}

func (l *httpAndTLSListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.done)
		err = l.Listener.Close()
	})
	return err
}

func (l *httpAndTLSListener) acceptLoop() {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			l.errMu.Lock()
			l.acceptErr = err
			l.errMu.Unlock()
			l.closeOnce.Do(func() { close(l.done) })
			return
		}
		select {
		case l.slots <- struct{}{}:
			go l.classify(conn)
		case <-l.done:
			_ = conn.Close()
			return
		default:
			_ = conn.Close()
		}
	}
}

func (l *httpAndTLSListener) classify(conn net.Conn) {
	defer func() { <-l.slots }()
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		_ = conn.Close()
		return
	}
	reader := bufio.NewReader(conn)
	first, err := reader.Peek(1)
	if err != nil {
		_ = conn.Close()
		return
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return
	}

	buffered := &bufferedConn{Conn: conn, reader: reader}
	var accepted net.Conn = buffered
	if first[0] == 0x16 {
		accepted = tls.Server(buffered, l.config)
	}
	select {
	case l.incoming <- accepted:
	case <-l.done:
		_ = accepted.Close()
	}
}

func (l *httpAndTLSListener) error() error {
	l.errMu.Lock()
	defer l.errMu.Unlock()
	if l.acceptErr != nil {
		return l.acceptErr
	}
	return net.ErrClosed
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

var _ net.Listener = (*httpAndTLSListener)(nil)
var _ net.Conn = (*bufferedConn)(nil)
