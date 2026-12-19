package main

import (
	"crypto/tls"
	"net"
	"net/http"
)

func serveHTTP(server *http.Server, listener net.Listener, certificate *tls.Certificate) error {
	if certificate == nil {
		return server.Serve(listener)
	}
	server.TLSConfig = &tls.Config{
		Certificates: []tls.Certificate{*certificate},
		MinVersion:   tls.VersionTLS12,
	}
	return server.ServeTLS(listener, "", "")
}
