package persist_test

import (
	"strings"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/link"
	"github.com/sageparadax/Tunnel-Panel/internal/persist"
)

// The unit file is a root-owned file systemd parses itself. An argv word with a
// space would be split into two arguments, and one with a newline would start a
// new directive — which is how a data field became command injection. Each word
// must be escaped as systemd expects, and % must be doubled because systemd
// expands specifiers even inside quotes.
func TestUnitEscapesArgvWords(t *testing.T) {
	spec := link.TunnelSpec{
		Name: "gre6-a-1", Kind: link.KindIP6GRE,
		Local: "2001:db8::1", Remote: "2001:db8::2",
		Ttl: 255, Mtu: 1400,
		TrafficClass: "0x10 2",
		FlowLabel:    "0x1\nevil",
	}
	unit := persist.NewRenderer("/sbin/ip", "/sbin/modprobe", "/bin/ping").Unit(spec, nil)

	if strings.Contains(unit, "\nevil") {
		t.Fatalf("a raw newline from an argv word started a new unit line:\n%s", unit)
	}
	if !strings.Contains(unit, `tclass "0x10 2"`) {
		t.Errorf("an argv word with a space was not quoted:\n%s", unit)
	}
	if !strings.Contains(unit, `flowlabel "0x1\nevil"`) {
		t.Errorf("an argv word with a newline was not escaped:\n%s", unit)
	}

	percent := spec
	percent.FlowLabel = "0x1%i"
	unit = persist.NewRenderer("/sbin/ip", "/sbin/modprobe", "/bin/ping").Unit(percent, nil)
	if !strings.Contains(unit, "flowlabel 0x1%%i") {
		t.Errorf("a percent sign was not doubled for systemd:\n%s", unit)
	}
}

// systemd expands $VAR and ${VAR} in ExecStart, so a literal dollar from a data
// field has to be doubled or it would be substituted before ip ever sees it.
func TestUnitEscapesDollarSigns(t *testing.T) {
	spec := link.TunnelSpec{
		Name: "gre6-a-1", Kind: link.KindIP6GRE,
		Local: "2001:db8::1", Remote: "2001:db8::2",
		Ttl: 255,
		// A bind device is where an operator-supplied value like "$HOME" can
		// reach the unit; use a free-form field to keep the fixture simple.
		FlowLabel: "0x1$i",
	}
	unit := persist.NewRenderer("/sbin/ip", "/sbin/modprobe", "/bin/ping").Unit(spec, nil)

	if !strings.Contains(unit, "flowlabel 0x1$$i") {
		t.Errorf("a dollar sign was not doubled for systemd:\n%s", unit)
	}
	if strings.Contains(unit, "0x1$i") {
		t.Errorf("a raw $VAR reached the unit and would be expanded:\n%s", unit)
	}

	bind := spec
	bind.FlowLabel = ""
	bind.BindDevice = "$HOME"
	unit = persist.NewRenderer("/sbin/ip", "/sbin/modprobe", "/bin/ping").Unit(bind, nil)
	if !strings.Contains(unit, "dev $$HOME") {
		t.Errorf("a dollar sign in the bind device was not doubled:\n%s", unit)
	}
}
