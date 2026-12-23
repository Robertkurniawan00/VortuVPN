//go:build windows

package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/vortuvpn/engine/internal/ipc"
)

func TestBridgeTokenValidationAndRotation(t *testing.T) {
	eng := NewEngine(false)
	tok1 := eng.GetBridgeToken()
	if len(tok1) != 48 {
		t.Fatalf("expected 48-char hex token, got len=%d (%q)", len(tok1), tok1)
	}
	if !eng.ValidateBridgeToken(tok1) {
		t.Fatalf("expected current token to validate")
	}
	if eng.ValidateBridgeToken("") || eng.ValidateBridgeToken("wrong-token") {
		t.Fatalf("expected invalid/empty tokens to be rejected")
	}

	tok2 := eng.RotateBridgeToken()
	if tok2 == tok1 || len(tok2) != 48 {
		t.Fatalf("expected rotated token to differ from original")
	}
	if eng.ValidateBridgeToken(tok1) {
		t.Fatalf("old token must be rejected after rotation")
	}
	if !eng.ValidateBridgeToken(tok2) {
		t.Fatalf("new rotated token must validate")
	}
}

func TestParseEndpointPortAndOvpnProto(t *testing.T) {
	if got := parseEndpointPort("1.2.3.4:51820", 1194); got != 51820 {
		t.Fatalf("expected 51820, got %d", got)
	}
	if got := parseEndpointPort("bad-endpoint", 1194); got != 1194 {
		t.Fatalf("expected fallback 1194, got %d", got)
	}

	ovpnTcp := "client\ndev tun\nproto tcp\nremote 203.0.113.10 443\n"
	ep, isTcp := parseOvpnEndpointAndProto(ovpnTcp)
	if ep != "203.0.113.10:443" || !isTcp {
		t.Fatalf("expected 203.0.113.10:443 tcp=true, got %s tcp=%v", ep, isTcp)
	}

	ovpnUdp := "client\ndev tun\nproto udp\nremote 198.51.100.7 1194\n"
	ep2, isTcp2 := parseOvpnEndpointAndProto(ovpnUdp)
	if ep2 != "198.51.100.7:1194" || isTcp2 {
		t.Fatalf("expected 198.51.100.7:1194 tcp=false, got %s tcp=%v", ep2, isTcp2)
	}
}

func TestCatalogFindAndBlacklist(t *testing.T) {
	eng := NewEngine(false)
	latFast := 32.0
	latSlow := 140.0
	eng.SetCatalog([]ipc.CatalogEntry{
		{ServerSummary: ipc.ServerSummary{ID: "sg1", Name: "SG Slow", CountryCode: "sg", Endpoint: "1.1.1.1:1194", LatencyMs: &latSlow}},
		{ServerSummary: ipc.ServerSummary{ID: "sg2", Name: "SG Fast", CountryCode: "sg", Endpoint: "1.1.1.2:1194", LatencyMs: &latFast}},
	})

	best, ok := eng.FindCatalogEntry("", "sg")
	if !ok || best.ID != "sg2" {
		t.Fatalf("expected fastest SG entry sg2, got ok=%v id=%s", ok, best.ID)
	}

	remaining := eng.RemoveAndBlacklistCatalogEntry("sg2", "1.1.1.2:1194")
	if remaining != 1 {
		t.Fatalf("expected 1 remaining catalog entry, got %d", remaining)
	}
	if !isCatalogEndpointDead("1.1.1.2:1194") {
		t.Fatalf("expected removed endpoint to be blacklisted")
	}
}

func TestBridgeTokenPersistenceAcrossRestart(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "bridge.token")
	eng1 := newEngineWithTokenPath(false, tokenFile)
	tok1 := eng1.GetBridgeToken()
	if !isValidHexToken(tok1) {
		t.Fatalf("expected valid 48-char hex token, got %q", tok1)
	}

	eng2 := newEngineWithTokenPath(false, tokenFile)
	if eng2.GetBridgeToken() != tok1 {
		t.Fatalf("expected reloaded engine to keep persisted token %s, got %s", tok1, eng2.GetBridgeToken())
	}

	tok2 := eng2.RotateBridgeToken()
	if tok2 == tok1 {
		t.Fatalf("expected rotated token to differ")
	}

	eng3 := newEngineWithTokenPath(false, tokenFile)
	if eng3.GetBridgeToken() != tok2 {
		t.Fatalf("expected rotated token to persist across restart")
	}
}

func TestResolveBypassDomainCIDRsWithContext(t *testing.T) {
	got := resolveBypassDomainCIDRs(context.Background(), []string{"1.1.1.1", "1.1.1.1", "  *.8.8.8.8 "})
	if len(got) != 2 || got[0] != "1.1.1.1/32" || got[1] != "8.8.8.8/32" {
		t.Fatalf("unexpected resolved CIDRs: %#v", got)
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if out := resolveBypassDomainCIDRs(cancelledCtx, []string{"1.1.1.1"}); len(out) != 0 {
		t.Fatalf("expected cancelled context to bail immediately, got %#v", out)
	}
}
