//go:build windows

package wfp

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	loadOnce     sync.Once
	dll          *windows.LazyDLL
	procEn       *windows.LazyProc
	procEnEx     *windows.LazyProc
	procDis      *windows.LazyProc
	procAct      *windows.LazyProc
	procAgApply  *windows.LazyProc
	procAgClear  *windows.LazyProc
	procAgCount  *windows.LazyProc
	loadErr      error
)

func initDLL() {
	loadOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			loadErr = err
			return
		}
		dllPath := filepath.Join(filepath.Dir(exe), "VortuVPN.Wfp.dll")
		if _, err := os.Stat(dllPath); err != nil {
			loadErr = fmt.Errorf("WFP DLL not found at %s: %w", dllPath, err)
			return
		}
		dll = windows.NewLazyDLL(dllPath)
		if err := dll.Load(); err != nil {
			loadErr = fmt.Errorf("failed to load VortuVPN.Wfp.dll: %w", err)
			return
		}
		procEn = dll.NewProc("vv_wfp_enable_killswitch")
		procEnEx = dll.NewProc("vv_wfp_enable_killswitch_ex")
		procDis = dll.NewProc("vv_wfp_disable_killswitch")
		procAct = dll.NewProc("vv_wfp_is_active")
		procAgApply = dll.NewProc("vv_wfp_apply_app_guard")
		procAgClear = dll.NewProc("vv_wfp_clear_app_guard")
		procAgCount = dll.NewProc("vv_wfp_get_app_guard_count")
	})
}

// EnableKillSwitch arms the native C Windows Filtering Platform kernel kill-switch.
func EnableKillSwitch(endpointIPv4 string, endpointPort uint16, tunLUID uint64, allowLan bool) error {
	return EnableKillSwitchEx(endpointIPv4, endpointPort, 0, tunLUID, allowLan, true)
}

// EnableKillSwitchEx arms WFP kill-switch with protocol-specific endpoint permit (6=TCP, 17=UDP, 0=both),
// IPv4 or IPv6 endpoint support, and configurable IPv6 leak blocking.
func EnableKillSwitchEx(endpointIP string, endpointPort uint16, endpointProto uint8, tunLUID uint64, allowLan bool, blockIpv6 bool) error {
	initDLL()
	if loadErr != nil {
		return loadErr
	}

	parsed := net.ParseIP(strings.TrimSpace(endpointIP))
	if parsed == nil {
		return fmt.Errorf("invalid IP endpoint %q for WFP kill-switch", endpointIP)
	}

	var ip4HostOrder uint32
	var ip6Ptr uintptr
	var ip6Buf [16]byte
	if v4 := parsed.To4(); v4 != nil {
		ip4HostOrder = binary.BigEndian.Uint32(v4)
	} else if v6 := parsed.To16(); v6 != nil {
		copy(ip6Buf[:], v6)
		ip6Ptr = uintptr(unsafe.Pointer(&ip6Buf[0]))
	} else {
		return fmt.Errorf("unsupported IP endpoint %q for WFP kill-switch", endpointIP)
	}

	allowLanInt := uintptr(0)
	if allowLan {
		allowLanInt = 1
	}
	blockV6Int := uintptr(0)
	if blockIpv6 {
		blockV6Int = 1
	}

	if procEnEx != nil {
		r1, _, callErr := procEnEx.Call(
			uintptr(ip4HostOrder),
			ip6Ptr,
			uintptr(endpointPort),
			uintptr(endpointProto),
			uintptr(tunLUID),
			allowLanInt,
			blockV6Int,
		)
		if r1 != 0 {
			return fmt.Errorf("vv_wfp_enable_killswitch_ex failed with Win32 error 0x%x (%v)", r1, callErr)
		}
		return nil
	}

	if ip4HostOrder == 0 {
		return fmt.Errorf("legacy WFP DLL does not support IPv6 endpoints")
	}
	r1, _, callErr := procEn.Call(
		uintptr(ip4HostOrder),
		uintptr(endpointPort),
		uintptr(tunLUID),
		allowLanInt,
	)
	if r1 != 0 {
		return fmt.Errorf("vv_wfp_enable_killswitch failed with Win32 error 0x%x (%v)", r1, callErr)
	}
	return nil
}

// ApplyAppGuard enforces real per-application WFP blocking and VPN-only locks.
func ApplyAppGuard(blockedExes []string, vpnOnlyExes []string, tunLUID uint64, vpnConnected bool) error {
	initDLL()
	if loadErr != nil {
		return loadErr
	}
	blockedJoined := strings.Join(blockedExes, ";")
	vpnOnlyJoined := strings.Join(vpnOnlyExes, ";")

	var bPtr, vPtr *uint16
	var err error
	if blockedJoined != "" {
		bPtr, err = windows.UTF16PtrFromString(blockedJoined)
		if err != nil {
			return err
		}
	}
	if vpnOnlyJoined != "" {
		vPtr, err = windows.UTF16PtrFromString(vpnOnlyJoined)
		if err != nil {
			return err
		}
	}

	connFlag := uintptr(0)
	if vpnConnected {
		connFlag = 1
	}

	r1, _, callErr := procAgApply.Call(
		uintptr(unsafe.Pointer(bPtr)),
		uintptr(unsafe.Pointer(vPtr)),
		uintptr(tunLUID),
		connFlag,
	)
	if r1 != 0 {
		return fmt.Errorf("vv_wfp_apply_app_guard failed with Win32 error 0x%x (%v)", r1, callErr)
	}
	return nil
}

// ClearAppGuard removes all VortuVPN per-application WFP rules atomically.
func ClearAppGuard() error {
	initDLL()
	if loadErr != nil {
		return loadErr
	}
	r1, _, callErr := procAgClear.Call()
	if r1 != 0 {
		return fmt.Errorf("vv_wfp_clear_app_guard failed with Win32 error 0x%x (%v)", r1, callErr)
	}
	return nil
}

// AppGuardFilterCount queries BFE for the real count of active VortuVPN App Guard filters.
func AppGuardFilterCount() int {
	initDLL()
	if loadErr != nil || procAgCount == nil {
		return 0
	}
	r1, _, _ := procAgCount.Call()
	return int(r1)
}

// DisableKillSwitch removes all VortuVPN WFP filters and sublayer atomically.
func DisableKillSwitch() error {
	initDLL()
	if loadErr != nil {
		return loadErr
	}
	r1, _, callErr := procDis.Call()
	if r1 != 0 {
		return fmt.Errorf("vv_wfp_disable_killswitch failed with Win32 error 0x%x (%v)", r1, callErr)
	}
	return nil
}

// IsActive reports whether the VortuVPN WFP kill-switch sublayer is currently installed.
func IsActive() bool {
	initDLL()
	if loadErr != nil {
		return false
	}
	r1, _, _ := procAct.Call()
	return r1 == 1
}
