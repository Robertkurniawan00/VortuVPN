package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/vortuvpn/engine/internal/wg"
)

func TestAllocateNextIP(t *testing.T) {
	ip1, err := allocateNextIP("10.66.66.1/24", nil)
	if err != nil || ip1 != "10.66.66.2" {
		t.Fatalf("expected 10.66.66.2, got %q err=%v", ip1, err)
	}
	peers := []PeerConfig{{Name: "a", AllowedIP: "10.66.66.2/32"}}
	ip2, err := allocateNextIP("10.66.66.1/24", peers)
	if err != nil || ip2 != "10.66.66.3" {
		t.Fatalf("expected 10.66.66.3, got %q err=%v", ip2, err)
	}
}

func TestBuildServerUAPIAndPerPeerStats(t *testing.T) {
	srvKP, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cliKP, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := ServerConfig{
		Interface:  "vortuvpn0",
		Address:    "10.66.66.1/24",
		ListenPort: 51820,
		MTU:        1420,
		PrivateKey: srvKP.PrivateKey,
		PublicKey:  srvKP.PublicKey,
		Peers: []PeerConfig{{
			Name:      "laptop",
			PublicKey: cliKP.PublicKey,
			AllowedIP: "10.66.66.2/32",
		}},
	}
	uapi, err := buildServerUAPI(cfg)
	if err != nil || !strings.Contains(uapi, "listen_port=51820") || !strings.Contains(uapi, "allowed_ip=10.66.66.2/32") {
		t.Fatalf("unexpected UAPI output err=%v:\n%s", err, uapi)
	}

	pubHex, _ := wg.Base64ToHex(cliKP.PublicKey)
	mockIpc := "public_key=" + pubHex + "\nrx_bytes=1234\ntx_bytes=5678\nlast_handshake_time_sec=1700000000\n"
	stats := parsePerPeerStats(mockIpc, cfg.Peers)
	if len(stats) != 1 || stats[0]["name"] != "laptop" || stats[0]["rx_bytes"] != uint64(1234) || stats[0]["tx_bytes"] != uint64(5678) {
		t.Fatalf("unexpected per-peer stats: %+v", stats)
	}
}

func TestSaveLoadConfigAtomicRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "server.json")
	in := ServerConfig{
		Interface:  "vortuvpn0",
		Address:    "10.66.66.1/24",
		ListenPort: 51820,
		MTU:        1420,
		WAN:        "eth0",
		PrivateKey: "priv",
		PublicKey:  "pub",
	}
	if err := saveConfig(path, in); err != nil {
		t.Fatalf("saveConfig: %v", err)
	}
	out, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if out.ListenPort != in.ListenPort || out.Address != in.Address || out.WAN != in.WAN {
		t.Fatalf("config round-trip mismatch: %+v vs %+v", in, out)
	}
}
