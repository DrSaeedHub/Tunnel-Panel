package rules

import (
	"context"
	"errors"
	"strings"
	"testing"

	panelexec "github.com/sageparadax/Tunnel-Panel/internal/exec"
)

func readBackBackend(runner *panelexec.FakeRunner) *Iptables {
	return NewIptables("/usr/sbin/iptables", "/usr/sbin/iptables-restore",
		"/usr/sbin/ip6tables", "/usr/sbin/ip6tables-restore", "", runner)
}

// TestIptablesReadBackReadsBothFamilies is CR-017. Only `iptables -S` was run,
// so every rule installed with ip6tables-restore looked absent for ever:
// verification rolled the apply back and reconcile saw drift that could never
// be repaired.
func TestIptablesReadBackReadsBothFamilies(t *testing.T) {
	const v4Rule = `-A GRE_PANEL_ACCT -d 198.51.100.20/32 -p tcp --dport 2044 -m comment --comment "grep:1"`
	const v6Rule = `-A GRE_PANEL_ACCT -d 2001:db8::2/128 -p tcp --dport 2044 -m comment --comment "grep:1"`

	runner := panelexec.NewFakeRunner()
	runner.Handler = func(argv []string) (panelexec.Result, error) {
		if len(argv) >= 2 && argv[1] == "-t" {
			// -t <table> -S <chain>: only the accounting chain has content.
			if len(argv) >= 5 && argv[3] == "-S" && argv[4] == ChainAcct {
				if strings.Contains(argv[0], "ip6tables") {
					return panelexec.Result{Stdout: v6Rule + "\n"}, nil
				}
				return panelexec.Result{Stdout: v4Rule + "\n"}, nil
			}
		}
		return panelexec.Result{}, nil
	}

	live, err := readBackBackend(runner).ReadBack(context.Background())
	if err != nil {
		t.Fatalf("ReadBack returned an unexpected error: %v", err)
	}
	if !strings.Contains(live.Text, "198.51.100.20") {
		t.Errorf("the IPv4 rule was not read back:\n%s", live.Text)
	}
	if !strings.Contains(live.Text, "2001:db8::2") {
		t.Errorf("the IPv6 rule was not read back:\n%s", live.Text)
	}

	accounting := 0
	for _, rule := range live.Rules {
		if rule.RouteRuleID == 1 && rule.Role == RoleAccounting {
			accounting++
		}
	}
	if accounting != 2 {
		t.Errorf("read back %d accounting rule(s) for the rule, want one per family", accounting)
	}
}

// TestIptablesReadBackChecksIPv6Jumps covers the second half of CR-017: a jump
// lost from a built-in ip6tables chain has to be reported too.
func TestIptablesReadBackChecksIPv6Jumps(t *testing.T) {
	runner := panelexec.NewFakeRunner()
	missing := "/usr/sbin/ip6tables -t filter -C FORWARD -j " + ChainFwd
	runner.Errors[missing] = errors.New("ip6tables: Bad rule (does a matching rule exist in that chain?)")

	live, err := readBackBackend(runner).ReadBack(context.Background())
	if err != nil {
		t.Fatalf("ReadBack returned an unexpected error: %v", err)
	}

	want := "IPv6 filter/FORWARD -> " + ChainFwd
	found := false
	for _, jump := range live.MissingJumps {
		if jump == want {
			found = true
		}
		if jump == "filter/FORWARD -> "+ChainFwd {
			t.Errorf("the IPv4 jump was reported missing when only the IPv6 one failed: %q", jump)
		}
	}
	if !found {
		t.Errorf("the missing IPv6 jump was not reported: %v", live.MissingJumps)
	}
}

// TestIptablesCountersMergeIPv6AndLocalChains is CR-031 and the accounting half
// of CR-014. Only iptables-save was read, so IPv6 quotas and traffic stayed at
// zero; the local output/input chains were not counted either.
func TestIptablesCountersMergeIPv6AndLocalChains(t *testing.T) {
	runner := panelexec.NewFakeRunner()
	runner.Responses["/usr/sbin/iptables-save -c -t filter"] = panelexec.Result{Stdout: `
[10:1000] -A GRE_PANEL_ACCT -d 198.51.100.20/32 -p tcp --dport 2044 -m comment --comment "grep:1"
[5:500] -A GRE_PANEL_ACCT -s 198.51.100.20/32 -p tcp --sport 2044 -m comment --comment "grep:1"
[2:200] -A GRE_PANEL_COUNTER_OUT -d 198.51.100.20/32 -p tcp --dport 2044 -m comment --comment "grep:1"
`}
	runner.Responses["/usr/sbin/ip6tables-save -c -t filter"] = panelexec.Result{Stdout: `
[3:300] -A GRE_PANEL_ACCT -d 2001:db8::2/128 -p tcp --dport 2044 -m comment --comment "grep:1"
[1:100] -A GRE_PANEL_ACCT -s 2001:db8::2/128 -p tcp --sport 2044 -m comment --comment "grep:1"
`}

	counters, err := readBackBackend(runner).Counters(context.Background())
	if err != nil {
		t.Fatalf("Counters returned an unexpected error: %v", err)
	}
	got, ok := counters[1]
	if !ok {
		t.Fatalf("no counter was read for the rule: %+v", counters)
	}
	if got.TxPackets != 15 || got.TxBytes != 1500 {
		t.Errorf("Tx = %d packets/%d bytes, want the IPv4, local and IPv6 figures summed (15/1500)",
			got.TxPackets, got.TxBytes)
	}
	if got.RxPackets != 6 || got.RxBytes != 600 {
		t.Errorf("Rx = %d packets/%d bytes, want the IPv4 and IPv6 figures summed (6/600)",
			got.RxPackets, got.RxBytes)
	}
}

// TestIptablesCountersKeepIPv4WhenIPv6SaveFails is CR-008: ipv6Available only
// proves the binaries exist, so a host whose ip6tables-save fails still has
// usable IPv4 counters and losing them blanks every quota on the panel.
func TestIptablesCountersKeepIPv4WhenIPv6SaveFails(t *testing.T) {
	runner := panelexec.NewFakeRunner()
	runner.Responses["/usr/sbin/iptables-save -c -t filter"] = panelexec.Result{Stdout: `
[7:700] -A GRE_PANEL_ACCT -d 198.51.100.20/32 -p tcp --dport 2044 -m comment --comment "grep:3"
[2:200] -A GRE_PANEL_ACCT -s 198.51.100.20/32 -p tcp --sport 2044 -m comment --comment "grep:3"
`}
	runner.Errors["/usr/sbin/ip6tables-save -c -t filter"] = errors.New("ip6tables-save: exit status 1")

	counters, err := readBackBackend(runner).Counters(context.Background())
	var partial *PartialCountersError
	if !errors.As(err, &partial) {
		t.Fatalf("want the IPv6 failure returned separately, got %v", err)
	}
	if partial.Family != FamilyIPv6 {
		t.Errorf("the partial failure names the family %q, want IPv6", partial.Family)
	}
	got, ok := counters[3]
	if !ok {
		t.Fatalf("the IPv4 counters were dropped when the IPv6 read failed: %+v", counters)
	}
	if got.TxPackets != 7 || got.TxBytes != 700 || got.RxPackets != 2 || got.RxBytes != 200 {
		t.Errorf("IPv4 counters = %+v, want the figures read before the IPv6 failure", got)
	}
}

// TestIptablesCountersSkipIPv6WhenAbsent keeps the IPv4-only host working:
// there is no ip6tables-save to run, and that is not a failure.
func TestIptablesCountersSkipIPv6WhenAbsent(t *testing.T) {
	runner := panelexec.NewFakeRunner()
	runner.Responses["/usr/sbin/iptables-save -c -t filter"] = panelexec.Result{Stdout: `
[4:400] -A GRE_PANEL_ACCT -d 198.51.100.20/32 -p tcp --dport 2044 -m comment --comment "grep:2"
`}
	backend := NewIptables("/usr/sbin/iptables", "/usr/sbin/iptables-restore",
		"", "", "", runner)

	counters, err := backend.Counters(context.Background())
	if err != nil {
		t.Fatalf("Counters returned an unexpected error: %v", err)
	}
	if counters[2].TxPackets != 4 {
		t.Errorf("the IPv4 counter was not read: %+v", counters)
	}
	for _, line := range runner.CommandLines() {
		if strings.Contains(line, "ip6tables-save") {
			t.Errorf("a host with no ip6tables ran ip6tables-save: %s", line)
		}
	}
}
