//go:build windows

package wf

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestToUint16UTF8AndNullTerminator(t *testing.T) {
	var a arena
	defer a.Dispose()

	for _, s := range []string{"Slipstream", "Туннель VPN", "a", "日本語テスト"} {
		ptr := toUint16(&a, s)
		if ptr == nil {
			t.Fatalf("toUint16(%q) = nil", s)
		}
		if got := windows.UTF16PtrToString(ptr); got != s {
			t.Errorf("toUint16(%q) decoded as %q", s, got)
		}
	}
	if toUint16(&a, "") != nil {
		t.Error("toUint16(\"\") != nil")
	}
}

func TestParseSecurityDescriptorRejectsEmptyOrShortBlob(t *testing.T) {
	var nilPtr uintptr
	if _, err := parseSecurityDescriptor(&nilPtr); err == nil {
		t.Error("parseSecurityDescriptor accepted nil blob pointer")
	}

	emptyBlob := fwpByteBlob{Size: 0, Data: nil}
	vEmpty := uintptr(unsafe.Pointer(&emptyBlob))
	if _, err := parseSecurityDescriptor(&vEmpty); err == nil {
		t.Error("parseSecurityDescriptor accepted empty blob")
	}

	shortBytes := [4]byte{1, 2, 3, 4}
	shortBlob := fwpByteBlob{Size: 4, Data: &shortBytes[0]}
	vShort := uintptr(unsafe.Pointer(&shortBlob))
	if _, err := parseSecurityDescriptor(&vShort); err == nil {
		t.Error("parseSecurityDescriptor accepted 4-byte truncated SD blob")
	}
}

func TestParseHelpersRejectNilPointers(t *testing.T) {
	var nilPtr uintptr
	if _, err := parseSID(&nilPtr); err == nil {
		t.Error("parseSID accepted nil pointer")
	}
	if _, err := parseRange0(&nilPtr, typeUint16); err == nil {
		t.Error("parseRange0 accepted nil pointer")
	}
	if got := parseV4AddrAndMask(&nilPtr); got.IsValid() {
		t.Errorf("parseV4AddrAndMask(nil) = %v, want invalid", got)
	}
	if got := parseV6AddrAndMask(&nilPtr); got.IsValid() {
		t.Errorf("parseV6AddrAndMask(nil) = %v, want invalid", got)
	}
	if got, err := fromCondition0(nil, 100000, nil); err == nil || got != nil {
		t.Errorf("fromCondition0(nil, 100000) = %v, %v; want error", got, err)
	}
}
