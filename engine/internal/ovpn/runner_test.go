//go:build windows

package ovpn

import (
	"strings"
	"testing"
)

func TestSanitizeConfigInjectsWintunAndRemovesDangerousHooks(t *testing.T) {
	sample := `
client
dev tun
proto tcp
remote 203.0.113.5 443
script-security 2
up /tmp/evil.sh
plugin /tmp/evil.so
pkcs11-providers C:\evil\pwn.dll
engine C:\evil\eng.dll
config C:\evil\bypass.ovpn
ca C:\Windows\System32\secret.pem
cipher AES-128-CBC
<ca>
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
</ca>
`
	out := SanitizeConfig(sample, 17505, `C:\tmp\mgmt.pass`, `C:\tmp\auth.txt`, true, []string{"1.1.1.1"})
	for _, forbidden := range []string{"evil.sh", "evil.so", "pwn.dll", "pkcs11-providers", "eng.dll", "bypass.ovpn", "secret.pem", "script-security 2"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("expected dangerous directive %q to be stripped:\n%s", forbidden, out)
		}
	}
	for _, want := range []string{
		"script-security 0",
		"windows-driver wintun",
		"providers legacy default",
		"tls-cert-profile insecure",
		"mssfix 1360",
		"rcvbuf 4194304",
		"sndbuf 4194304",
		"block-outside-dns",
		"block-ipv6",
		`management 127.0.0.1 17505 "C:\\tmp\\mgmt.pass"`,
		"dhcp-option DNS 1.1.1.1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected sanitized config to contain %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "management-hold") {
		t.Fatalf("management-hold must not be injected (causes OpenVPN 2.6 startup hold race):\n%s", out)
	}

	// Modern AEAD config should NOT downgrade TLS cert profile or load legacy provider
	modern := "client\ndev tun\nproto udp\nremote 198.51.100.2 1194\ndata-ciphers AES-256-GCM\n"
	outModern := SanitizeConfig(modern, 17506, "", "", true, []string{"1.1.1.1"})
	if strings.Contains(outModern, "tls-cert-profile insecure") || strings.Contains(outModern, "providers legacy default") {
		t.Fatalf("modern AEAD config must not enable legacy/insecure TLS:\n%s", outModern)
	}
	if !strings.Contains(outModern, "tls-cert-profile preferred") {
		t.Fatalf("expected preferred TLS cert profile for modern config:\n%s", outModern)
	}

	outLoopback := SanitizeConfig(sample, 17505, "", `C:\tmp\auth.txt`, true, []string{"127.0.0.53"})
	if strings.Contains(outLoopback, "block-outside-dns") {
		t.Fatalf("block-outside-dns must not be injected when loopback DNS shield (127.0.0.53) is active:\n%s", outLoopback)
	}
	if !strings.Contains(outLoopback, "dhcp-option DNS 127.0.0.53") {
		t.Fatalf("expected loopback DNS override 127.0.0.53:\n%s", outLoopback)
	}
}

func TestFilterNonOverlappingBypassCIDRsSkipsTunnelSubnet(t *testing.T) {
	out := FilterNonOverlappingBypassCIDRs("10.8.0.6/32", []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"203.0.113.5/32",
		"192.168.0.0/16",
	})
	if len(out) != 3 {
		t.Fatalf("expected 3 non-overlapping prefixes (10.0.0.0/8 skipped + dedup), got %d: %v", len(out), out)
	}
	for _, p := range out {
		if p.String() == "10.0.0.0/8" {
			t.Fatalf("expected 10.0.0.0/8 to be skipped when tunnel IP is 10.8.0.6/32")
		}
	}
}
