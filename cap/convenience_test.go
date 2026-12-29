package cap

import (
	"syscall"
	"testing"
)

func TestSetModeNoPrivFailures(t *testing.T) {
	// The fake system calls change nothing, so this needs no privilege.
	for i, v := range []struct {
		badBound  Value
		badNNP    bool
		badCapset int
		want      error
	}{
		{badBound: MaxBits()},
		{badBound: 0, want: syscall.EPERM},
		{badBound: MaxBits() - 1, want: syscall.EPERM},
		{badBound: MaxBits(), badNNP: true, want: syscall.EINVAL},
		{badBound: MaxBits(), badCapset: 2, want: syscall.EACCES},
		{badBound: 3, badNNP: true, badCapset: 2, want: syscall.EPERM},
	} {
		drops, nnps, capsets := 0, 0, 0
		sc := &syscaller{
			w3: func(trap, a1, a2, a3 uintptr) (uintptr, uintptr, syscall.Errno) {
				switch {
				case trap == syscall.SYS_CAPSET:
					capsets++
					if capsets == v.badCapset {
						return 0, 0, syscall.EACCES
					}
				case trap == syscall.SYS_PRCTL && a1 == prCapBSetDrop:
					drops++
					if Value(a2) == v.badBound {
						return 0, 0, syscall.EPERM
					}
				}
				return 0, 0, 0
			},
			w6: func(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, syscall.Errno) {
				// Expected if the test was started with some ambient bits raised.
				if trap == syscall.SYS_PRCTL && a1 == prCapAmbient && a2 == prCapAmbientClearAll {
					return 0, 0, 0
				}
				if trap != syscall.SYS_PRCTL || a1 != prSetNoNewPrivs {
					t.Fatalf("[%d] unexpected 6 argument system call: %d(%d, ...)", i, trap, a1)
				}
				nnps++
				if v.badNNP {
					return 0, 0, syscall.EINVAL
				}
				return 0, 0, 0
			},
		}
		if err := sc.setMode(ModeNoPriv); err != v.want {
			t.Errorf("[%d] got=%v, want=%v", i, err, v.want)
		}
		if want := int(MaxBits()); drops != want {
			t.Errorf("[%d] tried to drop %d bounding values, want=%d", i, drops, want)
		}
		if nnps != 1 || capsets != 2 {
			t.Errorf("[%d] got no_new_privs=%d capset=%d calls, want 1 and 2", i, nnps, capsets)
		}
	}
}
