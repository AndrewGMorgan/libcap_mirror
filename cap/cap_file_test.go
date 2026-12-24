//go:build linux && go1.16
// +build linux,go1.16

package cap

import (
	"encoding/binary"
	"fmt"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestFiles(t *testing.T) {
	old := GetProc()
	if present, err := old.GetFlag(Permitted, SETFCAP); err != nil {
		t.Fatalf("no file capability support: %v", err)
	} else if !present {
		t.Skip("no privilege for setting file capabilities")
	}
	elev, err := old.Dup()
	if err != nil {
		t.Fatalf("cannot duplicate [%v]: %v", old, err)
	}
	if err := elev.SetFlag(Effective, true, SETFCAP); err != nil {
		t.Fatalf("unable to effect SETFCAP: %v", err)
	}
	if err := elev.SetProc(); err != nil {
		t.Fatalf("unable to raise SETFCAP: %v", err)
	}
	defer old.SetProc()
	td := t.TempDir()
	reg := fmt.Sprint(td, "/reg")
	link := fmt.Sprint(td, "/sym")
	if err := os.WriteFile(reg, []byte("secure"), 0700); err != nil {
		t.Fatalf("unable to create target file %q: %v", reg, err)
	}
	if err := os.Symlink(reg, link); err != nil {
		t.Fatalf("unable to create target symlink %q to file %q: %v", link, reg, err)
	}
	if err := elev.SetFile(link); err == nil {
		t.Fatal("package supports applying file caps through symlinks!")
	}
	if err := elev.SetFile(reg); err != nil {
		t.Fatalf("unable to set file capability on %q: %v", reg, err)
	}
	if fc, err := GetFile(reg); err != nil {
		t.Errorf("unable to read file capability from %q: %v", reg, err)
	} else if diff, err := fc.Cf(elev); err != nil {
		t.Errorf("error comparing file capability got=[%v] want=[%v]: %v", fc, elev, err)
	} else if diff != 0 {
		t.Errorf("read capability [%v] != written one [%v] on %q", fc, elev, reg)
	}
	var lesser *Set
	if err := lesser.SetFile(reg); err != nil {
		t.Errorf("unable to remove file cap from %q: %v", reg, err)
	}

	if err := os.Chmod(reg, 0); err != nil {
		t.Fatalf("unable to drop access bits to %q: %v", reg, err)
	}
	lesser = NewSet()
	lesser.SetFlag(Permitted, true, SETFCAP)
	if err := lesser.SetFile(reg); err != nil {
		t.Fatalf("unable to set lesser capabilities [%v] on %q: %v", lesser, reg, err)
	}
	if fc, err := GetFile(reg); err != nil {
		t.Errorf("unable to read file capability from %q: %v", reg, err)
	} else if diff, err := fc.Cf(lesser); err != nil {
		t.Errorf("error comparing file capability got=[%v] want=[%v]: %v", fc, lesser, err)
	} else if diff != 0 {
		t.Errorf("read capability [%v] != written one [%v] on %q", fc, lesser, reg)
	}

	lesser = nil
	if err := lesser.SetFile(reg); err != nil {
		t.Errorf("unable to remove file cap from %q: %v", reg, err)
	}

	// A FIFO must be rejected promptly, not block waiting for a
	// writer to appear (regression test for the O_NONBLOCK open).
	fifo := fmt.Sprint(td, "/fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatalf("unable to create fifo %q: %v", fifo, err)
	}
	if err := elev.SetFile(fifo); err == nil {
		t.Fatal("package supports applying file caps to a fifo!")
	}
}

func TestFileEffectiveInvariant(t *testing.T) {
	c := NewSet()
	if err := c.SetFlag(Permitted, true, CHOWN, DAC_OVERRIDE); err != nil {
		t.Fatal(err)
	}
	if err := c.SetFlag(Effective, true, CHOWN); err != nil {
		t.Fatal(err)
	}
	if _, err := c.packFileCap(); err != ErrBadSet {
		t.Fatalf("partial effective set encoded with error %v, want %v", err, ErrBadSet)
	}
	if err := c.SetFlag(Effective, true, DAC_OVERRIDE); err != nil {
		t.Fatal(err)
	}
	if _, err := c.packFileCap(); err != nil {
		t.Fatalf("complete effective set rejected: %v", err)
	}
	if err := c.ClearFlag(Effective); err != nil {
		t.Fatal(err)
	}
	if _, err := c.packFileCap(); err != nil {
		t.Fatalf("empty effective set rejected: %v", err)
	}
}

func TestFileNSOwner(t *testing.T) {
	c := NewSet()
	if err := c.SetFlag(Permitted, true, CHOWN); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []int{0, 1, 1000} {
		c.SetNSOwner(uid)
		d, err := c.packFileCap()
		if err != nil {
			t.Errorf("uid=%d: failed to pack: %v", uid, err)
			continue
		}
		if uid == 0 {
			var raw2 vfsCaps2
			if len(d) != binary.Size(raw2) {
				t.Fatalf("packFileCap(nsRoot=%d) len=%d, want %d", uid, len(d), binary.Size(raw2))
			}
		} else {
			var raw3 vfsCaps3
			if len(d) != binary.Size(raw3) {
				t.Fatalf("packFileCap(nsRoot=%d) len=%d, want %d", uid, len(d), binary.Size(raw3))
			}
		}
		got, err := digestFileCap(d, len(d), nil)
		if err != nil {
			t.Errorf("uid=%d: failed to digest [% x]: %v", uid, d, err)
			continue
		}
		if err := same(got, c); err != nil {
			t.Errorf("uid=%d: %v", uid, err)
		}
	}
	c.SetNSOwner(-1)
	if _, err := c.packFileCap(); err != ErrBadValue {
		t.Errorf("uid=-1: got=%v, want=%v", err, ErrBadValue)
	}
}

func TestSetFdConcurrentMutation(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "setfd-deadlock-")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// Keep c invalid so SetFd returns from serialization before any syscall.
	c := NewSet()
	if err := c.SetFlag(Effective, true, CHOWN); err != nil {
		t.Fatal(err)
	}

	const (
		readers = 2
		calls   = 1000
	)
	start := make(chan struct{})
	stop := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		<-start
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				c.SetNSOwner(i & 1)
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(readers)
	for i := 0; i < readers; i++ {
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < calls; j++ {
				if err := c.SetFd(f); err != ErrBadSet {
					t.Errorf("SetFd() = %v, want %v", err, ErrBadSet)
					return
				}
			}
		}()
	}
	readersDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(readersDone)
	}()
	close(start)

	select {
	case <-readersDone:
		close(stop)
		<-writerDone
	case <-time.After(5 * time.Second):
		close(stop)
		t.Fatal("file capability calls deadlocked with a concurrent Set mutation")
	}
}

func TestSpecialFileFailsClosed(t *testing.T) {
	if !specialFile(^uintptr(0)) {
		t.Fatal("specialFile(invalid fd) returned false, want true")
	}
}

func TestDigestFileCapExactSize(t *testing.T) {
	var buf [24]byte
	binary.LittleEndian.PutUint32(buf[0:4], vfsCapRevision1)
	if _, err := digestFileCap(buf[:], 20, nil); err != ErrBadSize {
		t.Errorf("digestFileCap(v1, 20 bytes) = %v, want %v", err, ErrBadSize)
	}
	binary.LittleEndian.PutUint32(buf[0:4], vfsCapRevision2)
	if _, err := digestFileCap(buf[:], 24, nil); err != ErrBadSize {
		t.Errorf("digestFileCap(v2, 24 bytes) = %v, want %v", err, ErrBadSize)
	}
}
