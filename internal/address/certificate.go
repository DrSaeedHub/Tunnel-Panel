package address

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
)

// CertificateHosts returns concrete DNS and IP subject alternative names from
// the leaf certificate. Wildcard names are omitted because they are patterns,
// not usable URL hosts; operators can enter a covered hostname manually.
func CertificateHosts(path string) ([]string, error) {
	cert, err := readLeafCertificate(path)
	if err != nil {
		return nil, err
	}

	hosts := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses))
	seen := make(map[string]bool, cap(hosts))
	for _, host := range cert.DNSNames {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if host == "" || strings.HasPrefix(host, "*.") || seen[host] {
			continue
		}
		seen[host] = true
		hosts = append(hosts, host)
	}
	for _, ip := range cert.IPAddresses {
		host := ip.String()
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		hosts = append(hosts, host)
	}
	return hosts, nil
}

// CertificateCoversHost checks the hostname against the leaf certificate's
// subject alternative names using Go's standard TLS hostname verification.
func CertificateCoversHost(path, host string) error {
	cert, err := readLeafCertificate(path)
	if err != nil {
		return err
	}
	if err := cert.VerifyHostname(host); err != nil {
		return fmt.Errorf("certificate does not cover %q: %w", host, err)
	}
	return nil
}

// PublicHost chooses the host to show in a panel URL: an explicit override,
// the first concrete SAN from a TLS certificate, or the bind address.
func PublicHost(configuredHost string, certificateHosts []string, bindHost string) string {
	if configuredHost != "" {
		return configuredHost
	}
	if len(certificateHosts) > 0 {
		return certificateHosts[0]
	}
	switch bindHost {
	case "0.0.0.0", "::", "":
		if host := FirstNonLoopbackAddress(); host != "" {
			return host
		}
		return "127.0.0.1"
	default:
		return bindHost
	}
}

// FirstNonLoopbackAddress returns the first non-loopback IPv4 address, when
// one is configured on the host.
func FirstNonLoopbackAddress() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() || ipnet.IP.To4() == nil {
			continue
		}
		return ipnet.IP.String()
	}
	return ""
}

func readLeafCertificate(path string) (*x509.Certificate, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading certificate file: %w", err)
	}
	for len(body) > 0 {
		block, rest := pem.Decode(body)
		if block == nil {
			break
		}
		body = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing certificate: %w", err)
		}
		return cert, nil
	}
	return nil, errors.New("certificate file contains no PEM certificate")
}
