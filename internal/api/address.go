package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/drs/gre-panel/internal/address"
	"github.com/drs/gre-panel/internal/audit"
	"github.com/drs/gre-panel/internal/config"
	"github.com/drs/gre-panel/internal/i18n"
	"github.com/drs/gre-panel/internal/model"
)

// AddressSources records where each half of the running address came from, so
// the interface can say "this is what the environment file asked for" rather
// than only reporting a number.
type AddressSources struct {
	Port    string `json:"port"`
	WebPath string `json:"web_path"`
}

// addressResponse is GET /system/address.
type addressResponse struct {
	BindHost                  string                `json:"bind_host"`
	Port                      int                   `json:"port"`
	PublicHost                string                `json:"public_host"`
	URLHost                   string                `json:"url_host"`
	CertificateHosts          []string              `json:"certificate_hosts"`
	TLSCertificateExpiry      *tlsCertificateExpiry `json:"tls_certificate_expiry,omitempty"`
	TLSCertificateExpiryError bool                  `json:"tls_certificate_expiry_error,omitempty"`
	// WebPath is empty when the panel is served at the root, which is a
	// supported configuration rather than a missing value.
	WebPath  string            `json:"web_path"`
	BasePath string            `json:"base_path"`
	URL      string            `json:"url"`
	Sources  AddressSources    `json:"sources"`
	Fallback *address.Fallback `json:"fallback,omitempty"`
	// CanApply is false when the panel could not bring itself back after a
	// restart, so the interface can explain instead of offering a control that
	// would take the panel down.
	CanApply       bool   `json:"can_apply"`
	CannotApplyWhy string `json:"cannot_apply_why,omitempty"`
	TLSEnabled     bool   `json:"tls_enabled"`
	TLSCertFile    string `json:"tls_cert_file"`
	TLSKeyFile     string `json:"tls_key_file"`
	HTTPEnabled    bool   `json:"http_enabled"`
	// ProtectedPorts are the ports a change will be refused for, listed up
	// front so the form can say so before the operator submits.
	ProtectedPorts []protectedPortInfo `json:"protected_ports"`
	// EnvFile reports the bootstrap file used by systemd. The panel updates TLS
	// certificate paths and the optional public hostname there; the database
	// remains authoritative for listen address changes.
	EnvFile addressEnvInfo `json:"env_file"`
}

type tlsCertificateExpiry struct {
	ExpiresAt     time.Time `json:"expires_at"`
	DaysRemaining int       `json:"days_remaining"`
	Expired       bool      `json:"expired"`
}

type protectedPortInfo struct {
	Port    int    `json:"port"`
	Reason  string `json:"reason"`
	Process string `json:"process,omitempty"`
}

type addressEnvInfo struct {
	Path      string `json:"path"`
	Port      int    `json:"port"`
	WebPath   string `json:"web_path"`
	Disagrees bool   `json:"disagrees"`
}

// panelAddressRequest is POST /system/address. Both fields are optional; what is
// absent keeps its current value, so changing the port does not silently move
// the web path.
type panelAddressRequest struct {
	Port        *int    `json:"port"`
	WebPath     *string `json:"web_path"`
	TLSCertFile *string `json:"tls_cert_file"`
	TLSKeyFile  *string `json:"tls_key_file"`
	PublicHost  *string `json:"public_host"`
	HTTPEnabled *bool   `json:"http_enabled"`
}

type certificateHostsRequest struct {
	TLSCertFile string `json:"tls_cert_file"`
	TLSKeyFile  string `json:"tls_key_file"`
}

type certificateHostsResponse struct {
	Hosts []string `json:"hosts"`
}

// addressChangeResponse is answered before anything is applied.
//
// That ordering is the point. The connection carrying this response is the one
// the restart is about to break, so the destination has to be in the operator's
// hands before the panel moves. A response sent afterwards would arrive at a
// socket that no longer exists.
type addressChangeResponse struct {
	URL         string `json:"url"`
	PreviousURL string `json:"previous_url"`
	Port        int    `json:"port"`
	WebPath     string `json:"web_path"`
	TLSEnabled  bool   `json:"tls_enabled"`
	HTTPEnabled bool   `json:"http_enabled"`
	// HealthURL is what the browser should poll to know the panel is back. It
	// is given rather than assembled by the frontend so there is one place that
	// knows an empty web path must not produce a double slash.
	HealthURL string `json:"health_url"`
	// Restarting is false when the values were stored but nothing could apply
	// them, which happens when the panel is not running under systemd.
	Restarting bool `json:"restarting"`
	// AutomaticRedirect is false when the current page's CSP does not allow
	// polling a different hostname. The UI then leaves the new address as an
	// explicit link instead of retrying a request the browser will block.
	AutomaticRedirect bool `json:"automatic_redirect"`
	// SessionSurvives is false when the change moves the cookie path, so the
	// interface can warn that signing in again will be necessary rather than
	// letting it look like a failure.
	SessionSurvives bool   `json:"session_survives"`
	Detail          string `json:"detail"`
}

// handleGetAddress reports where the panel is listening and what a change would
// be refused for.
func (s *Server) handleGetAddress(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.addressSnapshot(r.Context()))
}

func (s *Server) addressSnapshot(ctx context.Context) addressResponse {
	out := addressResponse{
		BindHost:         s.cfg.BindHost,
		Port:             s.cfg.BindPort,
		PublicHost:       s.cfg.PublicHost,
		URLHost:          s.publicHost(),
		CertificateHosts: []string{},
		WebPath:          s.cfg.WebPath,
		BasePath:         s.cfg.BasePath(),
		URL:              address.URL(s.cfg.URLScheme(), s.publicHost(), s.cfg.BindPort, s.cfg.WebPath),
		TLSEnabled:       s.cfg.TLSEnabled(),
		TLSCertFile:      s.cfg.TLSCertFile,
		TLSKeyFile:       s.cfg.TLSKeyFile,
		HTTPEnabled:      s.cfg.HTTPEnabled,
		Sources:          s.addressSources,
		Fallback:         s.addressFallback,
		CanApply:         s.underSystemd,
		ProtectedPorts:   []protectedPortInfo{},
		EnvFile: addressEnvInfo{
			Path:      s.envFilePath,
			Port:      s.cfg.SeedBindPort,
			WebPath:   s.cfg.SeedWebPath,
			Disagrees: s.cfg.SeedBindPort != s.cfg.BindPort || s.cfg.SeedWebPath != s.cfg.WebPath,
		},
	}
	out.CertificateHosts = s.certificateHostsFor(s.cfg.TLSCertFile)
	if out.TLSEnabled {
		if s.certificateExpiryError || s.certificateExpiresAt == nil {
			out.TLSCertificateExpiryError = true
		} else {
			now := time.Now()
			expiresAt := *s.certificateExpiresAt
			remaining := expiresAt.Sub(now)
			out.TLSCertificateExpiry = &tlsCertificateExpiry{
				ExpiresAt:     expiresAt,
				DaysRemaining: int(math.Ceil(remaining.Hours() / 24)),
				Expired:       !now.Before(expiresAt),
			}
		}
	}
	if !out.CanApply {
		out.CannotApplyWhy = i18n.T(ctx, "This panel was not started by systemd, so it cannot restart "+
			"itself. A change made here is stored and takes effect the next time the panel starts.")
	}
	if s.routeGuard != nil {
		for _, p := range s.routeGuard.ProtectedPorts(ctx) {
			// The panel's own port is not a refusal for this form: moving the
			// panel to where the panel already is is a no-op, not a hazard.
			if p.Port == s.cfg.BindPort {
				continue
			}
			out.ProtectedPorts = append(out.ProtectedPorts, protectedPortInfo{
				Port: p.Port, Reason: i18n.Tr(ctx, p.Reason), Process: p.Process,
			})
		}
	}
	return out
}

// publicHost is the address to put in a URL an operator will click. A wildcard
// bind is not a destination, so the host's own first address stands in for it.
func (s *Server) publicHost() string {
	return address.PublicHost(s.cfg.PublicHost, s.certificateHostsFor(s.cfg.TLSCertFile), s.cfg.BindHost)
}

func (s *Server) certificateHostsFor(certFile string) []string {
	if certFile == s.cfg.TLSCertFile {
		return s.certificateHosts
	}
	hosts, err := address.CertificateHosts(certFile)
	if err != nil {
		return nil
	}
	return hosts
}

// handleSetAddress changes the port, the web path, or both.
//
// The order is: validate everything, including a real bind of the requested
// port; store; answer with the new URL; and only then restart. A port that
// cannot be bound is refused here with the reason rather than written down and
// discovered at the next start, when the panel would be answering somewhere
// nobody expects.
func (s *Server) handleSetAddress(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ctx := r.Context()
	var req panelAddressRequest
	if err := decodeStrict(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, CodeInvalidRequest,
			i18n.T(ctx, "The request body is not valid JSON for this endpoint: %s", i18n.Tr(ctx, err.Error())),
			"", nil)
		return
	}
	if req.Port == nil && req.WebPath == nil && req.TLSCertFile == nil && req.TLSKeyFile == nil &&
		req.PublicHost == nil && req.HTTPEnabled == nil {
		writeError(w, http.StatusBadRequest, CodeValidationFailed,
			i18n.T(ctx, "Give a port, a web path, TLS certificate paths, or an HTTP access setting."), "", nil)
		return
	}
	if (req.TLSCertFile == nil) != (req.TLSKeyFile == nil) {
		writeError(w, http.StatusBadRequest, CodeValidationFailed,
			i18n.T(ctx, "Give both the TLS certificate and private key paths."), "tls_cert_file", nil)
		return
	}

	port := s.cfg.BindPort
	if req.Port != nil {
		port = *req.Port
	}
	webPath := s.cfg.WebPath
	if req.WebPath != nil {
		normalised, err := config.NormalizeWebPathContext(ctx, *req.WebPath)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed, err.Error(), "web_path", nil)
			return
		}
		webPath = normalised
	}

	certFile, keyFile := s.cfg.TLSCertFile, s.cfg.TLSKeyFile
	if req.TLSCertFile != nil {
		var err error
		certFile, keyFile, err = validateTLSFiles(ctx, *req.TLSCertFile, *req.TLSKeyFile)
		if err != nil {
			field := "tls_cert_file"
			if strings.Contains(err.Error(), "private key") {
				field = "tls_key_file"
			}
			writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed, err.Error(), field, nil)
			return
		}
	}
	tlsChanged := certFile != s.cfg.TLSCertFile || keyFile != s.cfg.TLSKeyFile
	httpEnabled := s.cfg.HTTPEnabled
	if req.HTTPEnabled != nil {
		httpEnabled = *req.HTTPEnabled
	}
	if !httpEnabled && certFile == "" {
		writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
			i18n.T(ctx, "HTTP cannot be disabled unless HTTPS is enabled."), "http_enabled", nil)
		return
	}
	httpChanged := httpEnabled != s.cfg.HTTPEnabled

	publicHost := s.cfg.PublicHost
	if req.PublicHost != nil {
		normalized, err := config.NormalizePublicHost(*req.PublicHost)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
				i18n.T(ctx, "The public host must be a DNS hostname or IP address, without a scheme, port, or path."),
				"public_host", nil)
			return
		}
		publicHost = normalized
	}
	publicHostChanged := publicHost != s.cfg.PublicHost
	certificateHosts := s.certificateHostsFor(certFile)
	if certFile != "" {
		targetHost := address.PublicHost(publicHost, certificateHosts, s.cfg.BindHost)
		if err := address.CertificateCoversHost(certFile, targetHost); err != nil {
			writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
				i18n.T(ctx, "The TLS certificate does not cover the public host %q. Choose a hostname listed in the certificate.",
					targetHost), "public_host", map[string]any{"host": targetHost})
			return
		}
	}

	if port == s.cfg.BindPort && webPath == s.cfg.WebPath && !tlsChanged && !publicHostChanged && !httpChanged {
		writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
			i18n.T(ctx, "The panel already has these settings, so there is nothing to change."), "", nil)
		return
	}

	if port != s.cfg.BindPort {
		if err := s.validateNewPort(ctx, port); err != nil {
			var v *addressRefusal
			if errors.As(err, &v) {
				writeError(w, http.StatusUnprocessableEntity, v.Code, v.Message, "port",
					map[string]any{"port": port})
				return
			}
			writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed, i18n.Tr(ctx, err.Error()), "port", nil)
			return
		}
	}

	// The seed recorded is the environment file as this process read it at
	// startup, which is the file this panel has actually seen.
	if err := address.Set(ctx, s.db, port, webPath,
		address.Seed{Port: s.cfg.SeedBindPort, WebPath: s.cfg.SeedWebPath, PortProvided: s.cfg.SeedBindPortSet, WebPathProvided: s.cfg.SeedWebPathSet}); err != nil {
		s.writeDomainError(w, r, err)
		return
	}
	if tlsChanged || publicHostChanged || httpChanged {
		values := map[string]string{
			config.EnvTLSCertFile: certFile,
			config.EnvTLSKeyFile:  keyFile,
			config.EnvPublicHost:  publicHost,
		}
		if httpChanged {
			values[config.EnvHTTPEnabled] = strconv.FormatBool(httpEnabled)
		}
		if err := config.SetEnvFileValues(s.envFilePath, values); err != nil {
			rollbackErr := address.Set(ctx, s.db, s.cfg.BindPort, s.cfg.WebPath,
				address.Seed{Port: s.cfg.SeedBindPort, WebPath: s.cfg.SeedWebPath, PortProvided: s.cfg.SeedBindPortSet, WebPathProvided: s.cfg.SeedWebPathSet})
			message := i18n.T(ctx, "The panel settings could not be saved: %v", err)
			if rollbackErr != nil {
				message = i18n.T(ctx, "The panel settings could not be saved (%v), and the panel address could not be rolled back (%v).",
					err, rollbackErr)
			}
			writeError(w, http.StatusInternalServerError, CodeInternal, message, "", nil)
			return
		}
	}

	// A cookie is scoped to a hostname and path, not to a port, so moving the
	// port keeps the session. A host or path change does not; leaving HTTPS
	// also drops the secure cookie.
	newHost := address.PublicHost(publicHost, certificateHosts, s.cfg.BindHost)
	sessionSurvives := (webPath == s.cfg.WebPath || s.cfg.WebPath == "") &&
		strings.EqualFold(newHost, s.publicHost()) &&
		!(s.cfg.TLSEnabled() && certFile == "")
	newScheme := "http"
	if certFile != "" {
		newScheme = "https"
	}
	response := addressChangeResponse{
		URL:               address.URL(newScheme, newHost, port, webPath),
		PreviousURL:       address.URL(s.cfg.URLScheme(), s.publicHost(), s.cfg.BindPort, s.cfg.WebPath),
		Port:              port,
		WebPath:           webPath,
		TLSEnabled:        certFile != "",
		HTTPEnabled:       httpEnabled,
		HealthURL:         address.HealthURL(newScheme, newHost, port, webPath),
		Restarting:        s.underSystemd,
		AutomaticRedirect: s.canPollHost(r.Host, newHost),
		SessionSurvives:   sessionSurvives,
	}
	if s.underSystemd {
		response.Detail = i18n.T(ctx, "The panel is restarting and will answer at the new address.")
	} else {
		response.Detail = i18n.T(ctx, "The new address was stored. This panel was not started by "+
			"systemd, so it cannot restart itself; restart it to apply the change.")
	}

	if s.audit != nil {
		entry := audit.Entry{
			ActionID:   model.AuditActionPanelAddressChange,
			TargetType: "PanelAddress",
			TargetID:   fmt.Sprint(port),
			Request: map[string]any{
				"port": port, "path_changed": webPath != s.cfg.WebPath,
				"public_host": publicHost, "previous_port": s.cfg.BindPort,
				"tls_enabled": certFile != "", "http_enabled": httpEnabled, "actor": "panel",
			},
			IsSuccess: true, Duration: time.Since(start), ClientIP: ClientIP(r),
		}
		if user := UserFromContext(ctx); user != nil {
			entry.UserID = &user.UserID
		}
		s.audit.Write(ctx, entry)
	}

	writeJSON(w, http.StatusOK, response)

	if s.underSystemd && s.restart != nil {
		s.restart(fmt.Sprintf("the panel address changed to %s", response.URL))
	}
}

func (s *Server) canPollHost(requestHost, targetHost string) bool {
	for _, host := range append([]string{hostWithoutPort(requestHost), s.cfg.PublicHost}, s.certificateHosts...) {
		if host != "" && strings.EqualFold(host, targetHost) {
			return true
		}
	}
	return false
}

func (s *Server) handleGetCertificateHosts(w http.ResponseWriter, r *http.Request) {
	var req certificateHostsRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.TLSCertFile == "" || req.TLSKeyFile == "" {
		writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
			i18n.T(r.Context(), "Give both the TLS certificate and private key paths."),
			"tls_cert_file", nil)
		return
	}
	certFile, _, err := validateTLSFiles(r.Context(), req.TLSCertFile, req.TLSKeyFile)
	if err != nil {
		field := "tls_cert_file"
		if strings.Contains(err.Error(), "private key") {
			field = "tls_key_file"
		}
		writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed, err.Error(), field, nil)
		return
	}
	hosts, err := address.CertificateHosts(certFile)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, CodeValidationFailed,
			i18n.T(r.Context(), "The certificate's DNS and IP names could not be read: %v", err),
			"tls_cert_file", nil)
		return
	}
	writeJSON(w, http.StatusOK, certificateHostsResponse{Hosts: hosts})
}

func validateTLSFiles(ctx context.Context, certFile, keyFile string) (string, string, error) {
	if certFile == "" && keyFile == "" {
		return "", "", nil
	}
	if certFile == "" {
		return "", "", i18n.Errorf(ctx, "The TLS certificate path is required when HTTPS is enabled.")
	}
	if keyFile == "" {
		return "", "", i18n.Errorf(ctx, "The TLS private key path is required when HTTPS is enabled.")
	}
	for _, entry := range []struct{ name, path string }{
		{name: "certificate", path: certFile},
		{name: "private key", path: keyFile},
	} {
		if !filepath.IsAbs(entry.path) {
			return "", "", i18n.Errorf(ctx, "The TLS %s path must be absolute.", entry.name)
		}
		if strings.ContainsAny(entry.path, "\x00\r\n") {
			return "", "", i18n.Errorf(ctx, "The TLS %s path contains a character that cannot be stored safely.", entry.name)
		}
	}
	certFile, keyFile = filepath.Clean(certFile), filepath.Clean(keyFile)
	certInfo, err := os.Stat(certFile)
	if err != nil {
		return "", "", i18n.Errorf(ctx, "The TLS certificate file could not be inspected: %v", err)
	}
	if !certInfo.Mode().IsRegular() {
		return "", "", i18n.Errorf(ctx, "The TLS certificate must be a regular file.")
	}
	if err := address.ValidatePrivateKeyFile(keyFile); err != nil {
		return "", "", i18n.Errorf(ctx, "The TLS private key file does not meet the ownership and permission requirements: %v", err)
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return "", "", i18n.Errorf(ctx, "The TLS certificate and private key could not be loaded: %v", err)
	}
	return certFile, keyFile, nil
}

// addressRefusal is a validation failure that carries its own code, so the
// interface can tell "that port is taken" from "that port is protected".
type addressRefusal struct {
	Code    string
	Message string
}

func (e *addressRefusal) Error() string { return e.Message }

// validateNewPort is the check that runs before anything is stored.
func (s *Server) validateNewPort(ctx context.Context, port int) error {
	if port < 1 || port > 65535 {
		return &addressRefusal{CodeValidationFailed,
			i18n.T(ctx, "A port must be between 1 and 65535; %d is not.", port)}
	}
	if port == s.cfg.BindPort {
		return nil // already ours, and the bind test below would refuse it
	}

	if s.routeGuard != nil {
		for _, p := range s.routeGuard.ProtectedPorts(ctx) {
			if p.Port != port || p.Port == s.cfg.BindPort {
				continue
			}
			return &addressRefusal{CodeProtectedPort,
				i18n.T(ctx, "Port %d cannot be used: %s.", port, i18n.Tr(ctx, p.Reason))}
		}
	}

	// The bind error is the kernel's own words, so it is passed on as it is.
	if err := address.Probe(s.cfg.BindHost, port); err != nil {
		return &addressRefusal{CodePortInUse,
			i18n.T(ctx, "Port %d cannot be bound on %s, so the panel would not come back on it: %s.",
				port, s.cfg.BindHost, cleanBindError(err))}
	}
	return nil
}

// cleanBindError trims Go's layered address text down to the part an operator
// needs. "listen tcp 0.0.0.0:22: bind: permission denied" becomes
// "permission denied".
func cleanBindError(err error) string {
	text := err.Error()
	if at := strings.LastIndex(text, ": "); at >= 0 && at+2 < len(text) {
		return text[at+2:]
	}
	return text
}

// decodeStrict refuses unknown fields, so a misspelled key is an error rather
// than a change that silently does not happen.
func decodeStrict(r *http.Request, into any) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	return nil
}
