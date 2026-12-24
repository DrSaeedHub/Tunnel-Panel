package settings

import (
	"context"
	"net"
	"testing"
)

func TestIsPublicIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"0.0.0.0", "224.0.0.1", "100.64.0.1", "198.18.0.1", "::1", "fe80::1", "fc00::1",
	}
	for _, s := range blocked {
		if IsPublicIP(net.ParseIP(s)) {
			t.Errorf("IsPublicIP(%s) = true, want false", s)
		}
	}
	allowed := []string{"8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"}
	for _, s := range allowed {
		if !IsPublicIP(net.ParseIP(s)) {
			t.Errorf("IsPublicIP(%s) = false, want true", s)
		}
	}
	if IsPublicIP(nil) {
		t.Error("IsPublicIP(nil) = true, want false")
	}
}

func TestValidateAPIBaseSyntax(t *testing.T) {
	ctx := context.Background()
	ok := map[string]string{
		"https://api.telegram.org":     "https://api.telegram.org",
		"https://api.telegram.org/":    "https://api.telegram.org",
		"https://api.telegram.org:443": "https://api.telegram.org:443",
		"  https://proxy.example.com  ": "https://proxy.example.com",
	}
	for in, want := range ok {
		got, err := ValidateAPIBaseSyntax(ctx, in)
		if err != nil {
			t.Errorf("ValidateAPIBaseSyntax(%q) errored: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("ValidateAPIBaseSyntax(%q) = %q, want %q", in, got, want)
		}
	}

	bad := []string{
		"", "api.telegram.org", "http://api.telegram.org", "ftp://api.telegram.org",
		"https://user:pass@api.telegram.org", "https://api.telegram.org:8443",
		"https://", "https:///path",
	}
	for _, in := range bad {
		if _, err := ValidateAPIBaseSyntax(ctx, in); err == nil {
			t.Errorf("ValidateAPIBaseSyntax(%q) accepted a bad base", in)
		}
	}
}

func TestValidateAPIBaseRefusesPrivateResolution(t *testing.T) {
	ctx := context.Background()
	defer func(orig func(string) ([]net.IP, error)) { lookupIP = orig }(lookupIP)

	lookupIP = func(host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	if _, err := ValidateAPIBase(ctx, "https://evil.example.com"); err == nil {
		t.Error("ValidateAPIBase accepted a host resolving to loopback")
	}

	lookupIP = func(host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("8.8.8.8")}, nil
	}
	if _, err := ValidateAPIBase(ctx, "https://api.telegram.org"); err != nil {
		t.Errorf("ValidateAPIBase rejected a public host: %v", err)
	}
}