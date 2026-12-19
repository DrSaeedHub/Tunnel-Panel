package address

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func writeHostCertificate(t *testing.T, dnsNames []string, ips []net.IP) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ignored.example"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cert.pem")
	body := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCertificateHostsReturnsUsableSANsAndOmitsWildcards(t *testing.T) {
	path := writeHostCertificate(t, []string{"Panel.Example.test", "*.example.test", "panel.example.test"}, []net.IP{net.ParseIP("203.0.113.7")})
	got, err := CertificateHosts(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"panel.example.test", "203.0.113.7"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("CertificateHosts() = %#v, want %#v", got, want)
	}
}

func TestCertificateCoversHostUsesSANVerification(t *testing.T) {
	path := writeHostCertificate(t, []string{"*.example.test"}, nil)
	if err := CertificateCoversHost(path, "panel.example.test"); err != nil {
		t.Fatalf("wildcard certificate rejected covered hostname: %v", err)
	}
	if err := CertificateCoversHost(path, "example.test"); err == nil {
		t.Error("wildcard certificate unexpectedly covered the apex domain")
	}
}

func TestPublicHostPreference(t *testing.T) {
	tests := []struct {
		name       string
		configured string
		certHosts  []string
		bindHost   string
		want       string
	}{
		{name: "configured host", configured: "manual.example.test", certHosts: []string{"cert.example.test"}, bindHost: "127.0.0.1", want: "manual.example.test"},
		{name: "certificate host", certHosts: []string{"cert.example.test"}, bindHost: "127.0.0.1", want: "cert.example.test"},
		{name: "specific bind host", bindHost: "192.0.2.10", want: "192.0.2.10"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := PublicHost(tt.configured, tt.certHosts, tt.bindHost); got != tt.want {
				t.Errorf("PublicHost() = %q, want %q", got, tt.want)
			}
		})
	}
}
