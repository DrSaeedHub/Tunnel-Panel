package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestServeHTTPWithoutCertificateServesPlainHTTP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("opening listener: %v", err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			http.Error(w, "unexpected TLS", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	defer server.Close()
	serveErr := make(chan error, 1)
	go func() { serveErr <- serveHTTP(server, listener, nil, true) }()

	response, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + listener.Addr().String())
	if err != nil {
		t.Fatalf("plain HTTP request failed without a certificate: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Errorf("HTTP response status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Errorf("shutting down HTTP server: %v", err)
	}
	if err := <-serveErr; err != http.ErrServerClosed {
		t.Errorf("serveHTTP returned %v after shutdown, want http.ErrServerClosed", err)
	}
}

func TestServeHTTPUsesConfiguredCertificateForHTTPS(t *testing.T) {
	certificate, parsed := testServerCertificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("opening listener: %v", err)
	}

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/https":
			if r.TLS == nil {
				http.Error(w, "TLS was not used", http.StatusInternalServerError)
				return
			}
		case "/http":
			if r.TLS != nil {
				http.Error(w, "unexpected TLS", http.StatusInternalServerError)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	defer server.Close()
	serveErr := make(chan error, 1)
	go func() { serveErr <- serveHTTP(server, listener, &certificate, true) }()

	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}
	response, err := client.Get("https://" + listener.Addr().String() + "/https")
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Errorf("HTTPS response status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}

	plainClient := &http.Client{Timeout: 3 * time.Second}
	response, err = plainClient.Get("http://" + listener.Addr().String() + "/http")
	if err != nil {
		t.Fatalf("plain HTTP request failed while HTTPS is enabled: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Errorf("HTTP response status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Errorf("shutting down TLS server: %v", err)
	}
	if err := <-serveErr; err != http.ErrServerClosed {
		t.Errorf("serveHTTP returned %v after shutdown, want http.ErrServerClosed", err)
	}
}

func TestServeHTTPCanBlockPlainHTTPWithoutDisablingHTTPS(t *testing.T) {
	certificate, parsed := testServerCertificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("opening listener: %v", err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}
	defer server.Close()
	serveErr := make(chan error, 1)
	go func() { serveErr <- serveHTTP(server, listener, &certificate, false) }()

	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	secureClient := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}
	response, err := secureClient.Get("https://" + listener.Addr().String())
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Errorf("HTTPS status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}

	response, err = (&http.Client{Timeout: 3 * time.Second}).Get("http://" + listener.Addr().String())
	if err != nil {
		t.Fatalf("HTTP block response failed: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUpgradeRequired {
		t.Errorf("HTTP status = %d, want %d", response.StatusCode, http.StatusUpgradeRequired)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Errorf("shutting down HTTP/TLS server: %v", err)
	}
	if err := <-serveErr; err != http.ErrServerClosed {
		t.Errorf("serveHTTP returned %v after shutdown, want http.ErrServerClosed", err)
	}
}

func testServerCertificate(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating private key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating test certificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing test certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("encoding test private key: %v", err)
	}
	certificate, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatalf("loading test key pair: %v", err)
	}
	return certificate, parsed
}
