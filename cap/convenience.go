package cap

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// This file contains convenience functions for libcap, to help
// users do the right thing with respect to capabilities for
// common actions.

// Secbits capture the prctl settable secure-bits of a process.
type Secbits uint

// SecbitNoRoot etc are the bitmasks associated with the supported
// Secbit masks.  Source: uapi/linux/securebits.h
const (
	SecbitNoRoot Secbits = 1 << iota
	SecbitNoRootLocked
	SecbitNoSetUIDFixup
	SecbitNoSetUIDFixupLocked
	SecbitKeepCaps
	SecbitKeepCapsLocked
	SecbitNoCapAmbientRaise
	SecbitNoCapAmbientRaiseLocked
)

const (
	securedBasicBits   = SecbitNoRoot | SecbitNoRootLocked | SecbitNoSetUIDFixup | SecbitNoSetUIDFixupLocked | SecbitKeepCapsLocked
	securedAmbientBits = securedBasicBits | SecbitNoCapAmbientRaise | SecbitNoCapAmbientRaiseLocked
)

// defines from uapi/linux/prctl.h
const (
	prGetKeepCaps   = 7
	prSetKeepCaps   = 8
	prGetSecureBits = 27
	prSetSecureBits = 28
	prSetNoNewPrivs = 38
	prGetNoNewPrivs = 39
)

func getSecbits() (Secbits, error) {
	v, err := multisc.prctlrcall(prGetSecureBits, 0, 0)
	if err != nil {
		return 0, err
	}
	return Secbits(v), nil
}

// GetSecbits returns the current setting of the process' Secbits.
func GetSecbits() Secbits {
	b, err := getSecbits()
	if err != nil {
		panic(err)
	}
	return b
}

func (sc *syscaller) setSecbits(s Secbits) error {
	_, err := sc.prctlwcall(prSetSecureBits, uintptr(s), 0)
	return err
}

// Set attempts to force the process Secbits to a value. This function
// will raise cap.SETPCAP in order to achieve this operation, and will
// completely lower the Effective Flag of the process upon returning.
func (s Secbits) Set() error {
	state, sc := scwStateSC()
	defer scwSetState(launchBlocked, state, -1)
	return sc.setSecbits(s)
}

// Mode summarizes a complicated secure-bits and capability mode in a
// libcap preferred way.
type Mode uint

// ModeUncertain etc are how libcap summarizes security modes
// involving capabilities and secure-bits.
const (
	ModeUncertain Mode = iota
	ModeNoPriv
	ModePure1EInit
	ModePure1E
	ModeHybrid
)

// GetMode assesses the current process state and summarizes it as
// a Mode. This function always succeeds. Unfamiliar modes are
// declared ModeUncertain.
func GetMode() Mode {
	b, err := getSecbits()
	if err != nil || ^b == 0 {
		return ModeUncertain
	}
	if b == 0 {
		return ModeHybrid
	}
	if b&securedBasicBits != securedBasicBits {
		return ModeUncertain
	}

	for c := Value(0); c < MaxBits(); c++ {
		v, err := GetAmbient(c)
		if err != nil {
			// EINVAL at c == 0 without the ambient raise
			// lock is indistinguishable from an
			// unsupported kernel; EINVAL at any in-range
			// capability above 0 means unknown state.
			if err != syscall.EINVAL || c != 0 ||
				b&SecbitNoCapAmbientRaise != 0 {
				return ModeUncertain
			}
			break
		}
		if v {
			return ModeUncertain
		}
	}

	w, err := GetPID(0)
	if err != nil {
		return ModeUncertain
	}
	e := NewSet()
	cf, _ := w.Cf(e)

	if cf.Has(Inheritable) {
		return ModePure1E
	}
	if cf.Has(Permitted) || cf.Has(Effective) {
		return ModePure1EInit
	}

	if MaxBits() == 0 {
		return ModeUncertain
	}
	for c := Value(0); c < MaxBits(); c++ {
		v, err := GetBound(c)
		if err != nil {
			// Every capability below MaxBits exists, so
			// any probe error means the bounding state
			// is unknown.
			return ModeUncertain
		}
		if v {
			return ModePure1EInit
		}
	}

	// ModeNoPriv also requires no_new_privs; without it a file
	// capability or setuid binary could regain privilege
	// across exec.
	if v, err := multisc.prctlrcall(prGetNoNewPrivs, 0, 0); err != nil {
		return ModeUncertain
	} else if v != 1 {
		return ModePure1EInit
	}

	return ModeNoPriv
}

// ErrBadMode is the error returned when an attempt is made to set an
// unrecognized libcap security mode.
var ErrBadMode = errors.New("unsupported mode")

func (sc *syscaller) setMode(m Mode) (err error) {
	switch m {
	case ModeNoPriv, ModePure1EInit, ModePure1E, ModeHybrid:
	default:
		return ErrBadMode
	}
	w, err := GetPID(0)
	if err != nil {
		return err
	}
	defer func() {
		if clearErr := w.ClearFlag(Effective); err == nil {
			err = clearErr
		}
		if setErr := sc.setProc(w); err == nil {
			err = setErr
		}
	}()

	if err := w.SetFlag(Effective, true, SETPCAP); err != nil {
		return err
	}
	if err := sc.setProc(w); err != nil {
		return err
	}

	if m == ModeHybrid {
		return sc.setSecbits(0)
	}

	// Accumulate the first error and keep attempting the
	// remaining privilege drops, mirroring the C implementation:
	// a failure must not leave more privilege than necessary.
	var modeErr error
	if m == ModeNoPriv || m == ModePure1EInit {
		if err := w.ClearFlag(Inheritable); err != nil {
			modeErr = err
		}
	}

	sb := securedAmbientBits
	_, probeErr := GetAmbient(0)
	if probeErr == syscall.EINVAL {
		// Existing ambient securebits prove the ambient API
		// is supported, so an EINVAL probe was injected. A
		// securebits probe error proves nothing either way,
		// so it must not downgrade to the basic securebits.
		ambientSupported := true
		if b, err := getSecbits(); err == nil &&
			b&SecbitNoCapAmbientRaise == 0 {
			ambientSupported = false
		}
		// Attempt the clear; success proves ambient is empty.
		// Only downgrade the securebits when support is
		// disproven and the probe still returns EINVAL.
		if err := sc.resetAmbient(); err != nil {
			if modeErr == nil {
				modeErr = err
			}
		} else if !ambientSupported {
			if _, err := GetAmbient(0); err == syscall.EINVAL {
				sb = securedBasicBits
			}
		}
	} else if err := sc.resetAmbient(); err != nil && modeErr == nil {
		modeErr = err
	}
	if err := sc.setSecbits(sb); err != nil && modeErr == nil {
		modeErr = err
	}

	if m != ModeNoPriv {
		return modeErr
	}

	// Attempt every bounding drop in the known capability range,
	// even if an earlier step failed. Note a failed ModeNoPriv is
	// not retryable: securebits are locked and Permitted
	// (including SETPCAP) is cleared by the deferred setProc.
	for c := Value(0); c < MaxBits(); c++ {
		if dropErr := sc.dropBound(c); dropErr != nil &&
			modeErr == nil {
			modeErr = dropErr
		}
	}
	if MaxBits() == 0 && modeErr == nil {
		modeErr = syscall.EIO
	}
	if clearErr := w.ClearFlag(Permitted); clearErr != nil &&
		modeErr == nil {
		modeErr = clearErr
	}
	if _, nnpErr := sc.prctlwcall6(prSetNoNewPrivs, 1, 0, 0, 0, 0); nnpErr != nil &&
		modeErr == nil {
		modeErr = nnpErr
	}
	return modeErr
}

// Set attempts to enter the specified mode. An attempt is made to
// enter the mode, so if you prefer this operation to be a no-op if
// entering the same mode, call only if GetMode() disagrees with
// the desired mode.
//
// This function will raise cap.SETPCAP in order to achieve this
// operation, and will completely lower the Effective Flag of the
// process' Set before returning. This function may fail for lack of
// permission or because (some of) the Secbits are already locked for
// the current process. ModeNoPriv also drops the whole bounding
// set and sets no_new_privs. Only the first failure is reported,
// and a failed ModeNoPriv is not retryable: securebits are locked
// and Permitted is cleared. Any error means privilege may be
// retained; do not exec less trusted code.
func (m Mode) Set() error {
	state, sc := scwStateSC()
	defer scwSetState(launchBlocked, state, -1)
	return sc.setMode(m)
}

// String returns the libcap conventional string for this mode.
func (m Mode) String() string {
	switch m {
	case ModeUncertain:
		return "UNCERTAIN"
	case ModeNoPriv:
		return "NOPRIV"
	case ModePure1EInit:
		return "PURE1E_INIT"
	case ModePure1E:
		return "PURE1E"
	case ModeHybrid:
		return "HYBRID"
	default:
		return "UNKNOWN"
	}
}

// validID reports whether id can be represented by a Linux uid_t or
// gid_t. The all-ones value is reserved by the kernel as an invalid ID.
func validID(id int) bool {
	return id >= 0 && uint64(id) < uint64(^uint32(0))
}

func (sc *syscaller) setUID(uid int) error {
	if !validID(uid) {
		return syscall.EINVAL
	}
	w, err := GetPID(0)
	if err != nil {
		return err
	}
	defer func() {
		w.ClearFlag(Effective)
		sc.setProc(w)
	}()

	if err := w.SetFlag(Effective, true, SETUID); err != nil {
		return err
	}

	// these may or may not work depending on whether or not they
	// are locked. We try them just in case.
	sc.prctlwcall(prSetKeepCaps, 1, 0)
	defer sc.prctlwcall(prSetKeepCaps, 0, 0)

	if err := sc.setProc(w); err != nil {
		return err
	}

	if _, _, err := sc.w3(sysSetUIDVariant, uintptr(uid), 0, 0); err != 0 {
		return err
	}
	return nil
}

// SetUID is a convenience function for robustly setting the UID and
// all other variants of UID (EUID etc) to the specified value without
// dropping the privilege of the current process. This function will
// raise cap.SETUID in order to achieve this operation, and will
// completely lower the Effective Flag of the process before
// returning. Unlike the traditional method of dropping privilege when
// changing from [E]UID=0 to some other UID, this function only can
// perform any change of UID if cap.SETUID is available, and this
// operation will not alter the Permitted Flag of the process' Set.
func SetUID(uid int) error {
	state, sc := scwStateSC()
	defer scwSetState(launchBlocked, state, -1)
	return sc.setUID(uid)
}

//go:uintptrescapes
func (sc *syscaller) setGroups(gid int, suppl []int) error {
	if !validID(gid) {
		return syscall.EINVAL
	}
	for _, g := range suppl {
		if !validID(g) {
			return syscall.EINVAL
		}
	}
	w, err := GetPID(0)
	if err != nil {
		return err
	}
	defer func() {
		w.ClearFlag(Effective)
		sc.setProc(w)
	}()

	if err := w.SetFlag(Effective, true, SETGID); err != nil {
		return err
	}
	if err := sc.setProc(w); err != nil {
		return err
	}

	if _, _, err := sc.w3(sysSetGIDVariant, uintptr(gid), 0, 0); err != 0 {
		return err
	}
	if len(suppl) == 0 {
		if _, _, err := sc.w3(sysSetGroupsVariant, 0, 0, 0); err != 0 {
			return err
		}
		return nil
	}

	// On linux gid values are 32-bits.
	gs := make([]uint32, len(suppl))
	for i, g := range suppl {
		gs[i] = uint32(g)
	}
	if _, _, err := sc.w3(sysSetGroupsVariant, uintptr(len(suppl)), uintptr(unsafe.Pointer(&gs[0])), 0); err != 0 {
		return err
	}
	return nil
}

// SetGroups is a convenience function for robustly setting the GID
// and all other variants of GID (EGID etc) to the specified value, as
// well as setting all of the supplementary groups. This function will
// raise cap.SETGID in order to achieve this operation, and will
// completely lower the Effective Flag of the process Set before
// returning.
func SetGroups(gid int, suppl ...int) error {
	state, sc := scwStateSC()
	defer scwSetState(launchBlocked, state, -1)
	return sc.setGroups(gid, suppl)
}

//go:uintptrescapes

// Prctlw is a convenience function for performing a syscall.Prctl()
// call that executes on all the threads of the process. It is called
// Prctlw because it is only appropriate to call this function when it
// is writing thread state that the caller wants to set on all OS
// threads of the process to observe POSIX semantics when Linux
// doesn't natively honor them. (Check prctl documentation for when it
// is appropriate to use this vs. a normal syscall.Prctl() call.)
func Prctlw(prVal uintptr, args ...uintptr) (int, error) {
	if n := len(args); n > 5 {
		return -1, fmt.Errorf("prctl supports up to 5 arguments (not %d)", n)
	}
	state, sc := scwStateSC()
	defer scwSetState(launchBlocked, state, -1)
	as := make([]uintptr, 5)
	copy(as, args)
	return sc.prctlwcall6(prVal, as[0], as[1], as[2], as[3], as[4])
}

//go:uintptrescapes

// Prctl is a convenience function that performs a syscall.Prctl()
// that either reads state using a single OS thread, or performs a
// Prctl that is treated as a process wide setting. It is provided for
// symmetry reasons, but is equivalent to simply calling the
// corresponding syscall function.
func Prctl(prVal uintptr, args ...uintptr) (int, error) {
	if n := len(args); n > 5 {
		return -1, fmt.Errorf("prctl supports up to 5 arguments (not %d)", n)
	}
	as := make([]uintptr, 5)
	copy(as, args)
	return singlesc.prctlrcall6(prVal, as[0], as[1], as[2], as[3], as[4])
}
