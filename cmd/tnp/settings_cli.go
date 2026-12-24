package main

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/drs/gre-panel/internal/address"
	"github.com/drs/gre-panel/internal/model"
	"github.com/drs/gre-panel/internal/settings"
)

func (a *app) cmdSettings(ctx context.Context, args []string) int {
	if len(args) == 0 {
		a.sayf("usage: tnp settings <list|get|set|reset>")
		return exitUsage
	}
	env, err := readPanelEnv(a.envPath)
	if err != nil {
		a.failf("%v", err)
		return exitFailed
	}
	database, err := a.openDB(env)
	if err != nil {
		a.failf("%v", err)
		return exitFailed
	}
	defer database.Close() //nolint:errcheck // command owns this database handle
	store, err := settings.New(ctx, database)
	if err != nil {
		a.failf("loading panel settings: %v", err)
		return exitFailed
	}

	switch args[0] {
	case "list":
		if len(args) != 1 {
			a.sayf("usage: tnp settings list")
			return exitUsage
		}
		schema := store.Schema()
		if a.jsonOut {
			a.emit(schema, func() {})
			return exitOK
		}
		for _, entry := range schema {
			value, _ := json.Marshal(entry.Value)
			a.sayf("%-40s %-14s %s", entry.Key, entry.Type, value)
		}
		return exitOK

	case "get":
		if len(args) != 2 {
			a.sayf("usage: tnp settings get <key>")
			return exitUsage
		}
		value, ok := store.Get(args[1])
		if !ok {
			a.failf("unknown setting %q", args[1])
			return exitUsage
		}
		a.emit(map[string]any{"key": args[1], "value": value}, func() {
			encoded, err := json.Marshal(value)
			if err != nil {
				a.failf("encoding setting %s: %v", args[1], err)
				return
			}
			a.sayf("%s = %s", args[1], encoded)
		})
		return exitOK

	case "set":
		if len(args) != 3 {
			a.sayf("usage: tnp settings set <key> <JSON-value>")
			return exitUsage
		}
		var value any
		if err := json.Unmarshal([]byte(args[2]), &value); err != nil {
			a.failf("value must be valid JSON: %v", err)
			return exitUsage
		}
		changed, err := store.Update(ctx, map[string]any{args[1]: value}, nil)
		if err != nil {
			a.failf("setting %s was not saved: %v", args[1], err)
			return exitFailed
		}
		a.audit(ctx, database, model.AuditActionSettingUpdate, true,
			map[string]any{"keys": []string{args[1]}, "actor": "cli"}, "")
		return a.finishSettingsChange(ctx, env, changed)

	case "reset":
		if len(args) < 2 {
			a.sayf("usage: tnp settings reset <key> [key...]")
			return exitUsage
		}
		keys := append([]string(nil), args[1:]...)
		sort.Strings(keys)
		changed, err := store.Reset(ctx, keys)
		if err != nil {
			a.failf("settings were not reset: %v", err)
			return exitFailed
		}
		a.audit(ctx, database, model.AuditActionSettingUpdate, true,
			map[string]any{"reset_keys": keys, "actor": "cli"}, "")
		return a.finishSettingsChange(ctx, env, changed)

	default:
		a.sayf("tnp settings: unknown action %q", args[0])
		return exitUsage
	}
}

func (a *app) finishSettingsChange(ctx context.Context, env *panelEnv, changed []string) int {
	if len(changed) == 0 {
		a.sayf("Settings already had the requested values; nothing changed.")
		return exitOK
	}
	if !readServiceState(ctx).Installed {
		a.sayf("Updated settings: %s. Restart the panel process to apply them.", strings.Join(changed, ", "))
		return exitOK
	}
	client, err := env.healthClient()
	if err != nil {
		a.failf("settings were saved, but the panel health check could not be prepared: %v", err)
		return exitFailed
	}
	current, err := a.currentAddress(ctx)
	if err != nil {
		a.failf("settings were saved, but the panel address could not be resolved: %v", err)
		return exitFailed
	}
	if err := restartService(ctx); err != nil {
		a.failf("settings were saved, but restarting the panel failed: %v", err)
		return exitFailed
	}
	healthURL := address.HealthURL(env.URLScheme(), a.loopbackHost(env), current.Port, current.WebPath)
	if err := address.WaitForHealth(ctx, client, healthURL, comeBackTimeout, comeBackInterval); err != nil {
		a.failf("settings were saved and the panel restarted, but it did not answer at %s: %v", healthURL, err)
		return exitFailed
	}
	a.sayf("Updated settings and restarted the panel: %s", strings.Join(changed, ", "))
	return exitOK
}
