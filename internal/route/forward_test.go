package route

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sageparadax/Tunnel-Panel/internal/exec"
	"github.com/sageparadax/Tunnel-Panel/internal/persist"
)

func TestEnableRollsBackWhenIPv6ForwardingCannotBeSet(t *testing.T) {
	for _, withExistingConfig := range []bool{false, true} {
		name := "removes-new-config"
		if withExistingConfig {
			name = "restores-existing-config"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			proc := filepath.Join(root, "proc", "sys", "net")
			ipv4Path := filepath.Join(proc, "ipv4", "ip_forward")
			ipv6Path := filepath.Join(proc, "ipv6", "conf", "all", "forwarding")
			for _, path := range []string{filepath.Dir(ipv4Path), filepath.Dir(ipv6Path)} {
				if err := os.MkdirAll(path, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			ipv4Before := []byte("0\n")
			if withExistingConfig {
				ipv4Before = []byte("1\n")
			}
			if err := os.WriteFile(ipv4Path, ipv4Before, 0o644); err != nil {
				t.Fatal(err)
			}
			// The invalid sysctl path is reached only after IPv4 has been
			// enabled, exercising rollback of both the live flag and file.
			if err := os.Mkdir(ipv6Path, 0o755); err != nil {
				t.Fatal(err)
			}

			sysctlPath := filepath.Join(root, "sysctl.conf")
			store := persist.NewStore(filepath.Join(root, "systemd"), filepath.Join(root, "networkd"), "", exec.NewFakeRunner())
			renderer := persist.NewRenderer("", "", "")
			forwarding := &Forwarding{
				Root: root, SysctlPath: sysctlPath, Store: store, Renderer: renderer,
			}
			var configBefore []byte
			if withExistingConfig {
				configBefore = []byte(renderer.SysctlFile([]persist.SysctlValue{{
					Key: SysctlIPv4Forward, Value: "1", Previous: "0",
				}}))
				if _, err := store.Write(context.Background(), sysctlPath, string(configBefore), false); err != nil {
					t.Fatal(err)
				}
			}

			err := forwarding.Enable(context.Background(), true, false)
			if err == nil || !strings.Contains(err.Error(), "forwarding") {
				t.Fatalf("Enable error = %v, want the IPv6 sysctl failure", err)
			}
			ipv4, err := os.ReadFile(ipv4Path)
			if err != nil {
				t.Fatal(err)
			}
			if string(ipv4) != string(ipv4Before) {
				t.Errorf("IPv4 forwarding remained changed after failed enable: %q", ipv4)
			}
			configAfter, err := os.ReadFile(sysctlPath)
			if withExistingConfig {
				if err != nil {
					t.Fatalf("existing sysctl config was not restored: %v", err)
				}
				if string(configAfter) != string(configBefore) {
					t.Errorf("sysctl config changed after failed enable:\n got %q\nwant %q", configAfter, configBefore)
				}
			} else if !os.IsNotExist(err) {
				t.Errorf("failed enable left a persistent sysctl file behind (read err: %v)", err)
			}
		})
	}
}
