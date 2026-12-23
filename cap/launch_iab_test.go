package cap

import (
	"syscall"
	"testing"
)

func TestLaunchInvalidIAB(t *testing.T) {
	called := false
	e := NewLauncher("/no/such/program", []string{"program"}, nil)
	e.Callback(func(*syscall.ProcAttr, interface{}) error {
		called = true
		return nil
	})

	e.SetIAB(&IAB{})
	if pid, err := e.Launch(nil); err != ErrBadValue || pid != -1 {
		t.Errorf("invalid IAB: got=(%d, %v), want=(-1, %v)", pid, err, ErrBadValue)
	}
	if called {
		t.Error("the callback was called for a launch with an invalid IAB")
	}

	// Both of these replace the invalid value.
	for i, iab := range []*IAB{nil, IABGetProc()} {
		e.SetIAB(&IAB{})
		e.SetIAB(iab)
		if _, err := e.Launch(nil); err != syscall.ENOENT {
			t.Errorf("[%d] got=%v, want=%v", i, err, syscall.ENOENT)
		}
	}

	// A FuncLauncher() ignores the SetIAB() value.
	e = FuncLauncher(func(interface{}) error { return nil })
	e.SetIAB(&IAB{})
	if _, err := e.Launch(nil); err != nil {
		t.Errorf("function launch failed: %v", err)
	}
}
