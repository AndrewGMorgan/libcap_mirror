package cap

import (
	"syscall"
	"testing"
)

// fakeSyscaller returns probeErr for ambient probes and otherwise
// delegates reads to the real syscaller it was built from. Write
// calls are recorded and succeed without touching kernel state,
// except ambient clear-all, which returns clearErr. Tests must
// not run in parallel: the ambient probes read the package level
// multisc, so each test swaps it and restores it afterwards.
func fakeSyscaller(real *syscaller, probeErr, clearErr syscall.Errno) (sc *syscaller, clearCalls, writeCalls *int) {
	clearCalls = new(int)
	writeCalls = new(int)
	sc = &syscaller{
		r3: real.r3,
		r6: func(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, syscall.Errno) {
			if a1 == prCapAmbient && a2 == prCapAmbientIsSet {
				return 0, 0, probeErr
			}
			return real.r6(trap, a1, a2, a3, a4, a5, a6)
		},
		w3: func(trap, a1, a2, a3 uintptr) (uintptr, uintptr, syscall.Errno) {
			*writeCalls++
			return 0, 0, 0
		},
		w6: func(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, syscall.Errno) {
			*writeCalls++
			if a1 == prCapAmbient && a2 == prCapAmbientClearAll {
				*clearCalls++
				return 0, 0, clearErr
			}
			return 0, 0, 0
		},
	}
	return sc, clearCalls, writeCalls
}

func TestResetAmbientProbeError(t *testing.T) {
	orig := multisc
	defer func() { multisc = orig }()

	// Probe blocked but clear succeeds: ambient is proven empty.
	sc, clearCalls, _ := fakeSyscaller(orig, syscall.EPERM, 0)
	multisc = sc
	if err := sc.resetAmbient(); err != nil {
		t.Fatalf("resetAmbient with working clear: %v", err)
	}
	if *clearCalls != 1 {
		t.Fatalf("clear-all calls = %d, want 1", *clearCalls)
	}

	// Probe and clear both blocked: must fail closed.
	sc, _, _ = fakeSyscaller(orig, syscall.EPERM, syscall.EPERM)
	multisc = sc
	if err := sc.resetAmbient(); err != syscall.EPERM {
		t.Fatalf("resetAmbient with blocked clear: %v, want EPERM", err)
	}

	// Probe EPERM but clear EINVAL: the ambient state is
	// unknown, so this must not be read as an unsupported
	// kernel.
	sc, _, _ = fakeSyscaller(orig, syscall.EPERM, syscall.EINVAL)
	multisc = sc
	if err := sc.resetAmbient(); err != syscall.EINVAL {
		t.Fatalf("resetAmbient EPERM probe, EINVAL clear: %v, want EINVAL", err)
	}

	// Probe and clear both EINVAL at cap 0: ambient caps are
	// unsupported on this kernel, which is not an error.
	sc, _, _ = fakeSyscaller(orig, syscall.EINVAL, syscall.EINVAL)
	multisc = sc
	if err := sc.resetAmbient(); err != nil {
		t.Fatalf("resetAmbient unsupported kernel: %v", err)
	}
}

func TestSetModeBadMode(t *testing.T) {
	orig := multisc
	sc, _, writeCalls := fakeSyscaller(orig, 0, 0)
	if err := sc.setMode(Mode(99)); err != ErrBadMode {
		t.Fatalf("setMode(99) = %v, want ErrBadMode", err)
	}
	if *writeCalls != 0 {
		t.Fatalf("setMode(99) made %d write calls, want 0", *writeCalls)
	}
}

func TestGetModeSecbitsError(t *testing.T) {
	orig := multisc
	defer func() { multisc = orig }()
	sc, _, _ := fakeSyscaller(orig, 0, 0)
	realR3 := orig.r3
	sc.r3 = func(trap, a1, a2, a3 uintptr) (uintptr, uintptr, syscall.Errno) {
		if a1 == prGetSecureBits {
			return 0, 0, syscall.EPERM
		}
		return realR3(trap, a1, a2, a3)
	}
	multisc = sc
	if m := GetMode(); m != ModeUncertain {
		t.Fatalf("GetMode with secbits probe blocked = %v, want ModeUncertain", m)
	}
}
