/*
 * Copyright (c) 2019-21,2024 Andrew G Morgan <morgan@kernel.org>
 *
 * This file contains a collection of routines that perform thread
 * synchronization to ensure that a whole process is running as a
 * single privilege entity - independent of the number of threads.
 *
 * The whole file would be unnecessary if glibc exported an explicit
 * psx_syscall()-like function that leveraged the nptl:setxid
 * mechanism to synchronize thread state over the whole process.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include "psx_syscall.h"
#include "libpsx.h"


#ifdef _PSX_DEBUG_MEMORY

static void *_psx_calloc(const char *file, const int line,
			 size_t nmemb, size_t size) {
    void *ptr = calloc(nmemb, size);
    fprintf(stderr, "psx:%d:%s:%d: calloc(%ld, %ld) -> %p\n", _psx_gettid(),
	    file, line, (long int)nmemb, (long int)size, ptr);
    return ptr;
}

static void _psx_free(const char *file, const int line, void *ptr) {
    fprintf(stderr, "psx:%d:%s:%d: free(%p)\n",
	    _psx_gettid(), file, line, ptr);
    return free(ptr);
}

#define calloc(a, b)  _psx_calloc(__FILE__, __LINE__, a, b)
#define free(a)       _psx_free(__FILE__, __LINE__, a)

#endif /* def _PSX_DEBUG_MEMORY */

/*
 * psx_load_syscalls() can be weakly defined in dependent libraries to
 * provide a mechanism for a library to optionally leverage this psx
 * mechanism. Specifically, when libcap calls psx_load_sycalls() it
 * provides a weakly declared default that maps its system calls to
 * the regular system call functions. However, when linked with psx,
 * this function here overrides the syscalls to be the psx ones.
 */
void psx_load_syscalls(long int (**syscall_fn)(long int,
					      long int, long int, long int),
		       long int (**syscall6_fn)(long int,
					       long int, long int, long int,
					       long int, long int, long int))
{
    *syscall_fn = psx_syscall3;
    *syscall6_fn = psx_syscall6;
}

/*
 * This global coordinates the PSX mechanism.
 */
__attribute__((visibility ("hidden"))) psx_tracker_t psx_tracker;

/* psx_mix is our trivial hash mixing for the thread reference map */
__attribute__((visibility ("hidden"))) long psx_mix(long value) {
    return value ^ (value >> 7) ^ (value >> 13) ^ (value >> 23);
}

/*
 * TID tracking map locking (cannot be used by a single thread in both
 * normal code and signal handler code - causing a deadlock).
 */
__attribute__((visibility ("hidden"))) void psx_map_lock(void)
{
    long pid = getpid();
    _psx_mu_lock(pid, &psx_tracker.map_mu);
}

/*
 * TID tracking map unlocking
 */
__attribute__((visibility ("hidden"))) void psx_map_unlock(void)
{
    _psx_mu_unlock(&psx_tracker.map_mu);
}

/*
 * psx_set_map is called psx_map_lock()ed. When __psx_syscall() grows
 * the map, other threads are stopped in the signal handler, and any of
 * them may have been interrupted inside malloc() or stdio while holding
 * a lock. So, neither can be used here: the map is mmap()ed.
 */
static void psx_set_map(int size)
{
    void *map = NULL;

    if (size > 0) {
	map = mmap(NULL, size * sizeof(psx_thread_ref_t),
			 PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
			 -1, 0);
	if (map == MAP_FAILED) {
	    static const char msg[] = "psx: no memory for thread map - aborting\n";
	    /* Terminate the program since the PSX mechanism can't work. */
	    syscall(SYS_write, STDERR_FILENO, msg, sizeof(msg) - 1);
	    kill(getpid(), SIGKILL);
	}
    }
    psx_tracker.map_entries = size;
    psx_tracker.map_mask = size - 1;
    psx_tracker.map = map;
}

/*
 * psx_resize_map is called psx_map_unlock()ed.
 *
 * This is where we can change the size of the map. The preserve
 * boolean indicates that the caller wants existing entries in the map
 * to migrate to the new map. A size of 0 will eliminate the map
 * completely.
 *
 * This code operates with raw system calls to avoid deadlocking inside
 * libc memory (re)allocation code.
 */
static void psx_resize_map(long size, int preserve, long ok_sweep)
{
    long old_entries;
    psx_thread_ref_t *old;

    psx_map_lock();

    old_entries = psx_tracker.map_entries;
    old = psx_tracker.map;

    psx_set_map(size);

    if (size > 0 && preserve) {
	long mask;
	int i;

	mask = psx_tracker.map_mask;
	for (i = 0; i < old_entries; i++) {
	    psx_thread_ref_t *y = &old[i];
	    if (y->sweep < ok_sweep) {
		/* no longer care about this entry */
		continue;
	    }
	    psx_thread_ref_t *z =
		&psx_tracker.map[psx_mix(y->tid) & mask];
	    z->tid = y->tid;
	    z->pending = y->pending;
	    z->retval = y->retval;
	    z->sweep = y->sweep;
	}
    }
    psx_map_unlock();

    if (old != NULL) {
	syscall(SYS_munmap, old, old_entries*sizeof(*old));
    }
}

/*
 * Forward declaration
 */
static void _psx_cleanup(void);

#define taskdir_fmt "/proc/%ld/task"

/*
 * psx_syscall_start initializes the psx subsystem. It is called
 * once and while locked.
 */
static void psx_syscall_start(void)
{
    static int registered;

    psx_tracker.initialized = 1;
    /*
     * All sorts of things are assumed by Linux and glibc and/or musl
     * about signal handlers and which can be blocked. Go has its own
     * idiosyncrasies too. We tried SIGRTMAX until
     *
     *   https://bugzilla.kernel.org/show_bug.cgi?id=210533
     *
     * We tried SYGSYS until
     *
     *   https://bugzilla.kernel.org/show_bug.cgi?id=219687
     *
     * Our current strategy is to aggressively intercept SIGNO=33,
     * something that is confirmed to be the case each time _PSX_SETUP
     * state is entered. Note, this signal is special and hidden by
     * glibc and musl, but we inject our use of it via raw system
     * calls and quietly cooperate with those library usages. Go
     * treats this signal specially (avoiding blocking it for extended
     * periods) because of its hidden glibc usage as discussed here:
     *
     *   https://github.com/golang/go/issues/42494
     */
    psx_tracker.pid_path =
	calloc(1, 3*sizeof(psx_tracker.pid) + sizeof(taskdir_fmt));
    psx_tracker.psx_sig = PSX_SIG;
    psx_tracker.actions = calloc(2, psx_actions_size());

    psx_map_lock();
    psx_set_map(256);
    psx_map_unlock();

    /*
     * Once is enough. A child fork()ed while another thread was in
     * exit() starts things again, but it must not call atexit(): that
     * thread may have held the lock libc has for it, and nothing
     * releases that lock in the child.
     */
    if (!registered) {
	registered = 1;
	atexit(_psx_cleanup);
    }
}

/*
 * This is one of two ways this library globally locks. Note, this is
 * not to be confused with psx_sig (interrupt) blocking - which is
 * performed when the signal handler is being confirmed.
 *
 * The other way only concerns the TID map tracking of each thread of
 * the program.
 */
__attribute__((visibility ("hidden"))) void psx_lock(void)
{
    long pid = getpid();
    _psx_mu_lock(pid, &psx_tracker.state_mu);
    if (psx_tracker.pid != pid) {
	if (!psx_tracker.initialized) {
	    psx_syscall_start();
	}
	psx_tracker.pid = pid;
	sprintf(psx_tracker.pid_path, taskdir_fmt, pid);
	psx_tracker.state = _PSX_IDLE;
	_psx_initialize(&psx_tracker.cmd.active, 0);
    }
}

/*
 * Library unlocking for non-map related locking.
 */
__attribute__((visibility ("hidden"))) void psx_unlock(void)
{
    _psx_mu_unlock(&psx_tracker.state_mu);
}

/*
 * psx_cond_wait is called locked, it unlocks and waits to obtain the
 * lock again, allowing other code to run that may require the
 * lock. This is the only way the psx code waits like this.
 */
__attribute__((visibility ("hidden"))) void psx_cond_wait(void)
{
    psx_unlock();
    _psx_sched_yield();
    psx_lock();
}

/*
 * _psx_cleanup its called when the program exits. It is used to free
 * any memory used by the thread tracker.
 *
 * This process can't use psx_syscall() any more, but a child fork()ed
 * from now on can: its pid is not psx_tracker.pid, so psx_lock() will
 * initialize things again for it.
 */
static void _psx_cleanup(void) {
    /*
     * We enter the exiting state and never exit that. This cleanup is
     * only done at program exit.
     */
    psx_lock();
    for (;;) {
	switch (psx_tracker.state) {
	case _PSX_IDLE:
	    psx_tracker.state = _PSX_EXITING;
	    psx_restore_sigaction();
	    /*
	     * Another thread can fork() at any time, so clear this
	     * before anything is released. Otherwise, the child uses
	     * what is already gone.
	     */
	    _psx_initialize(&psx_tracker.initialized, 0);
	    free(psx_tracker.actions);
	    psx_tracker.actions = NULL;
	    psx_resize_map(0, 0, 0);
	    free(psx_tracker.pid_path);
	    psx_tracker.pid_path = NULL;
	    /* FALL THROUGH - note psx_tracker.pid is still set to getpid() */
	case _PSX_EXITING: /* If called twice, just treat it as no-op. */
	    psx_unlock();
	    return;
	default:
	    psx_cond_wait();
	}
    }
}

/*
 * under lock perform a state transition. Changing state is generally
 * done via this function. However, there is a single exception in
 * _psx_cleanup().
 */
static void psx_new_state(psx_tracker_state_t was, psx_tracker_state_t is)
{
    psx_lock();
    while (psx_tracker.state != was) {
	psx_cond_wait();
    }
    psx_tracker.state = is;
    psx_unlock();
}

long int psx_syscall3(long int syscall_nr,
		      long int arg1, long int arg2, long int arg3) {
    return psx_syscall(syscall_nr, arg1, arg2, arg3);
}

long int psx_syscall6(long int syscall_nr,
		      long int arg1, long int arg2, long int arg3,
		      long int arg4, long int arg5, long int arg6) {
    return psx_syscall(syscall_nr, arg1, arg2, arg3, arg4, arg5, arg6);
}

/*
 * __psx_immediate_syscall does one syscall using the current
 * process.
 */
static long int __psx_immediate_syscall(long int syscall_nr,
					int count, long int *arg) {
    psx_tracker.cmd.syscall_nr = syscall_nr;
    psx_tracker.cmd.arg1 = count > 0 ? arg[0] : 0;
    psx_tracker.cmd.arg2 = count > 1 ? arg[1] : 0;
    psx_tracker.cmd.arg3 = count > 2 ? arg[2] : 0;

    if (count > 3) {
	psx_tracker.cmd.six = 1;
	psx_tracker.cmd.arg4 = arg[3];
	psx_tracker.cmd.arg5 = count > 4 ? arg[4] : 0;
	psx_tracker.cmd.arg6 = count > 5 ? arg[5] : 0;
	return syscall(syscall_nr,
		      psx_tracker.cmd.arg1,
		      psx_tracker.cmd.arg2,
		      psx_tracker.cmd.arg3,
		      psx_tracker.cmd.arg4,
		      psx_tracker.cmd.arg5,
		      psx_tracker.cmd.arg6);
    }

    psx_tracker.cmd.six = 0;
    return syscall(syscall_nr, psx_tracker.cmd.arg1,
		   psx_tracker.cmd.arg2, psx_tracker.cmd.arg3);
}

/*
 * glibc diropen/readdir API uses malloc/free internally and
 * empirically employ some sort of private mutex. The fact that psx
 * interrupts threads in arbitrary places guarantees that occasionally
 * the code in __psx_syscall() will interrupt functions in the middle
 * of performing these calls from other threads. Thus (and observed
 * with the libcap_psx_test) it's inevitable that this will interrupt
 * those functions while they hold a private lock. The net effect is
 * that we will fall into a deadlock condition if __psx_syscall() uses
 * diropen/readdir. So, we have opted to use raw system calls to read
 * directories instead. The whole of the psx functionality is really
 * low level, and only aimed at supporting Linux with its non-POSIX
 * LWP threading model, so we're OK with that.
 *
 * This same observation also applies to the thread tracking map
 * array.
 */

#define BUF_SIZE 4096

struct psx_linux_dirent64 {
    long long d_ino;
    long long d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[];
};

/*
 * __psx_syscall performs the syscall on the current thread and if no
 * error is detected it ensures that the syscall is also performed on
 * all (other) registered threads. The return code is the value for
 * the first invocation. It uses a trick to figure out how many
 * arguments the user has supplied. The other half of the trick is
 * provided by the macro psx_syscall() in the <sys/psx_syscall.h>
 * file. The trick is the 7th optional argument (8th over all) to
 * __psx_syscall is the count of arguments supplied to psx_syscall.
 *
 * User:
 *                       psx_syscall(nr, a, b);
 * Expanded by macro to:
 *                       __psx_syscall(nr, a, b, 6, 5, 4, 3, 2, 1, 0);
 * The eighth arg is now ------------------------------------^
 */
long int __psx_syscall(long int syscall_nr, ...) {
    long int arg[7];
    long i;

    va_list aptr;
    va_start(aptr, syscall_nr);
    for (i = 0; i < 7; i++) {
	arg[i] = va_arg(aptr, long int);
    }
    va_end(aptr);

    int count = arg[6];
    if (count < 0 || count > 6) {
	errno = EINVAL;
	return -1;
    }

    /*
     * Racing threads may be in the following function, each waiting
     * for their turn to execute a system call.
     */
    psx_new_state(_PSX_IDLE, _PSX_SETUP);
    psx_confirm_sigaction();

    long int ret = __psx_immediate_syscall(syscall_nr, count, arg);
    if (ret == -1) {
	/* Failure, so don't attempt parallel execution. */
	psx_new_state(_PSX_SETUP, _PSX_IDLE);
	goto defer;
    }

    int restore_errno = errno;
    psx_new_state(_PSX_SETUP, _PSX_SYSCALL);
    long self = _psx_gettid();
    _psx_initialize(&psx_tracker.active_tid, self);

    /*
     * To avoid deadlocks it is not safe to use psx_lock() until
     * comment below. To catch future regressions early, use a macro
     * trick.
     */
#define psx_lock() it_is_not_safe_to_use_psx_lock_here()

    /*
     * cleaning up before we start helps a fork()ed child not inherit
     * confusion from its parent.
     */
    psx_map_lock();
    memset(psx_tracker.map, 0,
	   psx_tracker.map_entries*sizeof(psx_thread_ref_t));
    psx_map_unlock();

    long sweep = 1;
    int some, incomplete, mismatch = 0, verified = 0;
    do {
	incomplete = 0;  /* count threads to return from signal handler */
	some = 0;        /* count threads still pending */
	sweep++;

	int fd = open(psx_tracker.pid_path, O_RDONLY | O_DIRECTORY);
	if (fd == -1) {
	    /* Terminate the program since the PSX mechanism can't work. */
	    fprintf(stderr, "(%d) failed to read %s - aborting\n", getpid(), psx_tracker.pid_path);
	    kill(psx_tracker.pid, SIGKILL);
	}

	/* Hunt for threads associated with this process. */
	for (;;) {
	    char buf[BUF_SIZE];
	    ssize_t nread = syscall(SYS_getdents64, fd, buf, BUF_SIZE);
	    if (nread == 0) {
		break;
	    } else if (nread < 0) {
		perror("getdents64 failed");
		kill(psx_tracker.pid, SIGKILL);
	    }

	    ssize_t offset;
	    unsigned short reclen;
	    for (offset = 0; offset < nread; offset += reclen) {
		/* deal with potential unaligned reads */
		memcpy(&reclen, buf + offset +
		       offsetof(struct psx_linux_dirent64, d_reclen),
		       sizeof(reclen));
		char *dir = (buf + offset +
			     offsetof(struct psx_linux_dirent64, d_name));
		long tid = atoi(dir);
		if (tid == 0 || tid == self) {
		    continue;
		}
		/*
		 * This present function is the only code that can
		 * resize the array, so this doesn't need a lock
		 * to compute here, but it will when *x is modified.
		 */
		long mix = psx_mix(tid);
		psx_thread_ref_t *x =
		    &psx_tracker.map[mix & psx_tracker.map_mask];
		if (x->tid != tid) {
		    if (x->tid != 0) {
			/* a collision */
			long entries = psx_tracker.map_entries;
			long oval, mask;
			for (oval = psx_mix(x->tid); ; entries <<= 1) {
			    mask = entries - 1;
			    if (((oval ^ mix) & mask) != 0) {
				/* no more collisions */
				break;
			    }
			}
			psx_resize_map(entries, 1, sweep - 1);
			x = &psx_tracker.map[mix & mask];
		    }
		    /*
		     * Mark this entry as tracking this thread.
		     */
		    psx_map_lock();
		    x->tid = tid;
		    x->pending = _PSX_SIG_PRIMED;
		    psx_map_unlock();

		    /*
		     * Done repeatedly but not until at least one
		     * thread has been marked pending.
		     */
		    _psx_initialize(&psx_tracker.cmd.active, 1);

		    /*
		     * There is a small chance that this signal may be
		     * racing with another user of this
		     * signal. However, being called twice should be
		     * handled correctly.
		     */
		    syscall(SYS_tkill, tid, psx_tracker.psx_sig);
		}

		psx_map_lock();
		x->sweep = sweep;
		incomplete++;
		if (x->pending != _PSX_SIG_DONE) {
		    some++;
		} else if (x->retval != ret) {
		    mismatch = 1;
		}
		psx_map_unlock();
	    }
	}
	close(fd);
	if (some) {
	    verified = 0;
	    _psx_sched_yield();
	} else {
	    verified++;
	}
	/*
	 * Continue looping until we've stopped finding newly pending
	 * threads.
	 */
    } while (verified < 2);

    /*
     * No threads remain pending, so we can indicate how many we
     * expect to complete signal handling, and that they are no longer
     * in the active phase, so they can each exit the signal handler.
     */
    _psx_initialize(&psx_tracker.incomplete, incomplete);
    _psx_initialize(&psx_tracker.cmd.active, 0);
    /* count them all exiting */
    while (_psx_value(&psx_tracker.incomplete) != 0) {
	_psx_sched_yield();
    }

    /*
     * OK to use psx_lock() again now, since no threads are blocked in
     * their signal handler and can resume any of their own
     * psx_unlock() activity.
     */
#undef psx_lock

    if (mismatch) {
	psx_lock();
	switch (psx_tracker.sensitivity) {
	case PSX_IGNORE:
	    break;
	default:
	    fprintf(stderr, "psx_syscall result differs.\n");
	    if (psx_tracker.cmd.six) {
		fprintf(stderr, "trap:%ld a123456=[%ld,%ld,%ld,%ld,%ld,%ld]\n",
			psx_tracker.cmd.syscall_nr,
			psx_tracker.cmd.arg1,
			psx_tracker.cmd.arg2,
			psx_tracker.cmd.arg3,
			psx_tracker.cmd.arg4,
			psx_tracker.cmd.arg5,
			psx_tracker.cmd.arg6);
	    } else {
		fprintf(stderr, "trap:%ld a123=[%ld,%ld,%ld]\n",
			psx_tracker.cmd.syscall_nr,
			psx_tracker.cmd.arg1,
			psx_tracker.cmd.arg2,
			psx_tracker.cmd.arg3);
	    }
	    fprintf(stderr, "results:");
	    for (i=0; i < psx_tracker.map_entries; i++) {
		psx_thread_ref_t *ref = &psx_tracker.map[i];
		if (ref->sweep != sweep) {
		    continue;
		}
		if (ret != ref->retval) {
		    fprintf(stderr, " %ld={%ld}", ref->tid, ref->retval);
		}
	    }
	    fprintf(stderr, " wanted={%ld}\n", ret);
	    if (psx_tracker.sensitivity == PSX_WARNING) {
		break;
	    }
	    kill(psx_tracker.pid, SIGKILL);
	}
	psx_unlock();
    }
    errno = restore_errno;
    _psx_initialize(&psx_tracker.active_tid, 0);
    psx_new_state(_PSX_SYSCALL, _PSX_IDLE);

defer:
    return ret;
}

/*
 * Change the PSX sensitivity level. If the threads appear to have
 * diverged in behavior, this can cause the library to notify the
 * user.
 */
int psx_set_sensitivity(psx_sensitivity_t level) {
    if (level < PSX_IGNORE || level > PSX_ERROR) {
	errno = EINVAL;
	return -1;
    }
    psx_lock();
    psx_tracker.sensitivity = level;
    psx_unlock();
    return 0;
}

/*
 * The following is required for legacy linkage libcap-2.71 and
 * earlier backward compatibility. The Go use of psx no longer has any
 * need for this, and does not provide the define when building this
 * code.
 */
#ifdef _LIBPSX_PTHREAD_LINKAGE

/*
 * psx requires this function to be provided by the linkage wrapping.
 */
extern int __real_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
				 void *(*start_routine) (void *), void *arg);

/*
 * forward declaration to keep the compiler happy.
 */
int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
			  void *(*start_routine) (void *), void *arg);

/*
 * __wrap_pthread_create is defined for legacy reasons, since whether
 * or not you use this wrapper to reach the __real_ functionality or
 * not isn't important to the psx mechanism any longer (since
 * libpsx-2.72).
 */
int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                         void *(*start_routine) (void *), void *arg) {
    return __real_pthread_create(thread, attr, start_routine, arg);
}

#endif /* _LIBPSX_PTHREAD_LINKAGE def */
