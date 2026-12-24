package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/drs/gre-panel/internal/settings"
)

func TestSettingsCommandCanSetGetAndResetValidatedValues(t *testing.T) {
	a, dbPath := testApp(t)
	seedPanelDatabase(t, dbPath, "operator", "correct horse battery staple")
	a.err = &bytes.Buffer{}
	a.out = &bytes.Buffer{}

	if code := a.cmdSettings(context.Background(), []string{"set", "monitor.enabled", "false"}); code != exitOK {
		t.Fatalf("settings set exited %d: %s", code, a.err.(*bytes.Buffer).String())
	}
	database, err := a.openDB(mustEnv(t, a))
	if err != nil {
		t.Fatal(err)
	}
	store, err := settings.New(context.Background(), database)
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	value, ok := store.Get("monitor.enabled")
	if !ok || value != false {
		database.Close()
		t.Fatalf("monitor.enabled = %v, want false", value)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	if code := a.cmdSettings(context.Background(), []string{"get", "monitor.enabled"}); code != exitOK {
		t.Fatalf("settings get exited %d: %s", code, a.err.(*bytes.Buffer).String())
	}
	if !strings.Contains(a.err.(*bytes.Buffer).String(), "monitor.enabled = false") {
		t.Errorf("settings get output = %q", a.err.(*bytes.Buffer).String())
	}

	if code := a.cmdSettings(context.Background(), []string{"reset", "monitor.enabled"}); code != exitOK {
		t.Fatalf("settings reset exited %d: %s", code, a.err.(*bytes.Buffer).String())
	}
	database, err = a.openDB(mustEnv(t, a))
	if err != nil {
		t.Fatal(err)
	}
	store, err = settings.New(context.Background(), database)
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	value, ok = store.Get("monitor.enabled")
	if !ok || value != true {
		database.Close()
		t.Fatalf("reset monitor.enabled = %v, want default true", value)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSettingsCommandRejectsInvalidJSONAndSettingValues(t *testing.T) {
	a, dbPath := testApp(t)
	seedPanelDatabase(t, dbPath, "operator", "correct horse battery staple")
	a.err = &bytes.Buffer{}
	a.out = &bytes.Buffer{}

	if code := a.cmdSettings(context.Background(), []string{"set", "monitor.enabled", "not-json"}); code != exitUsage {
		t.Errorf("invalid JSON exit = %d, want usage", code)
	}
	if code := a.cmdSettings(context.Background(), []string{"set", "monitor.enabled", `"yes"`}); code != exitFailed {
		t.Errorf("invalid setting value exit = %d, want failure", code)
	}
	if code := a.cmdSettings(context.Background(), []string{"reset"}); code != exitUsage {
		t.Errorf("reset without explicit key exit = %d, want usage", code)
	}
}

func TestSettingsListJSONCarriesTypedSchema(t *testing.T) {
	a, dbPath := testApp(t)
	seedPanelDatabase(t, dbPath, "operator", "correct horse battery staple")
	a.err = &bytes.Buffer{}
	a.out = &bytes.Buffer{}
	a.jsonOut = true

	if code := a.cmdSettings(context.Background(), []string{"list"}); code != exitOK {
		t.Fatalf("settings list exited %d: %s", code, a.err.(*bytes.Buffer).String())
	}
	var schema []settings.SchemaEntry
	if err := json.Unmarshal(a.out.(*bytes.Buffer).Bytes(), &schema); err != nil {
		t.Fatalf("settings list JSON is invalid: %v", err)
	}
	if len(schema) == 0 {
		t.Fatal("settings list returned an empty schema")
	}
}
