package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"path/filepath"

	"github.com/drs/gre-panel/internal/address"
	"github.com/drs/gre-panel/internal/config"
)

func (a *app) setHTTPS(ctx context.Context, certPath, keyPath string) error {
	env, err := readPanelEnv(a.envPath)
	if err != nil {
		return err
	}
	updates := map[string]string{
		config.EnvTLSCertFile: certPath,
		config.EnvTLSKeyFile:  keyPath,
	}
	if certPath == "" && keyPath == "" && !env.HTTPEnabled {
		updates[config.EnvHTTPEnabled] = "true"
	}
	if certPath != "" || keyPath != "" {
		if certPath == "" || keyPath == "" {
			return fmt.Errorf("HTTPS requires both a certificate path and a private key path")
		}
		if !filepath.IsAbs(certPath) || !filepath.IsAbs(keyPath) {
			return fmt.Errorf("TLS certificate and key paths must be absolute")
		}
		if err := address.ValidatePrivateKeyFile(keyPath); err != nil {
			return fmt.Errorf("validating TLS private key: %w", err)
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return fmt.Errorf("loading TLS certificate and key: %w", err)
		}
		if len(certificate.Certificate) == 0 {
			return fmt.Errorf("TLS certificate file %s contains no certificates", certPath)
		}
		certificateHosts, err := address.CertificateHosts(certPath)
		if err != nil {
			return fmt.Errorf("reading TLS certificate host names: %w", err)
		}
		host := address.PublicHost(env.PublicHost, certificateHosts, env.Host)
		if err := address.CertificateCoversHost(certPath, host); err != nil {
			return fmt.Errorf("TLS certificate does not cover the panel host %q: %w", host, err)
		}
	}
	return a.applyPanelEnvironment(ctx, env, updates)
}

func (a *app) setPublicHost(ctx context.Context, rawHost string) error {
	host, err := config.NormalizePublicHost(rawHost)
	if err != nil {
		return err
	}
	env, err := readPanelEnv(a.envPath)
	if err != nil {
		return err
	}
	if env.TLSCertFile != "" && host != "" {
		if err := address.CertificateCoversHost(env.TLSCertFile, host); err != nil {
			return fmt.Errorf("TLS certificate does not cover the public host %q: %w", host, err)
		}
	}
	return a.applyPanelEnvironment(ctx, env, map[string]string{config.EnvPublicHost: host})
}

func (a *app) applyPanelEnvironment(ctx context.Context, before *panelEnv, updates map[string]string) error {
	if err := config.SetEnvFileValues(a.envPath, updates); err != nil {
		return fmt.Errorf("saving panel environment: %w", err)
	}
	after, err := readPanelEnv(a.envPath)
	if err != nil {
		return fmt.Errorf("the settings were saved, but the new environment is invalid: %w", err)
	}
	service := readServiceState(ctx)
	if !service.Installed {
		a.sayf("Panel environment saved. The panel is not managed by systemd; restart it to apply the change.")
		return nil
	}

	current, err := a.currentAddress(ctx)
	if err != nil {
		return fmt.Errorf("settings were saved, but the panel address could not be resolved: %w", err)
	}
	newClient, err := after.healthClient()
	if err != nil {
		return fmt.Errorf("settings were saved, but the new HTTPS health check could not be prepared: %w", err)
	}
	newHealth := address.HealthURL(after.URLScheme(), a.loopbackHost(after), current.Port, current.WebPath)
	changeErr := restartService(ctx)
	if changeErr == nil {
		changeErr = address.WaitForHealth(ctx, newClient, newHealth, comeBackTimeout, comeBackInterval)
	}
	if changeErr == nil {
		a.sayf("Panel environment updated. The panel answers at %s.",
			address.URL(after.URLScheme(), a.publicHost(after), current.Port, current.WebPath))
		return nil
	}

	rollback := map[string]string{}
	for key := range updates {
		value, present := before.file.Get(key)
		if present {
			rollback[key] = value
			continue
		}
		switch key {
		case config.EnvHTTPEnabled:
			rollback[key] = "true"
		default:
			rollback[key] = ""
		}
	}
	if err := config.SetEnvFileValues(a.envPath, rollback); err != nil {
		return fmt.Errorf("the new settings failed (%v) and could not be restored: %w", changeErr, err)
	}
	if err := restartService(ctx); err != nil {
		return fmt.Errorf("the new settings failed (%v), were restored, but the previous service could not restart: %w",
			changeErr, err)
	}
	oldClient, err := before.healthClient()
	if err != nil {
		return fmt.Errorf("the new settings failed (%v) and were restored, but the old health check failed to initialize: %w",
			changeErr, err)
	}
	oldHealth := address.HealthURL(before.URLScheme(), a.loopbackHost(before), current.Port, current.WebPath)
	if err := address.WaitForHealth(ctx, oldClient, oldHealth, comeBackTimeout, comeBackInterval); err != nil {
		return fmt.Errorf("the new settings failed (%v), were restored, but the panel did not answer at its previous address: %w",
			changeErr, err)
	}
	return fmt.Errorf("the new settings failed (%v); the previous settings were restored and the panel is answering",
		changeErr)
}
