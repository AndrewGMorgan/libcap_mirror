/*
 * Confirm that cap_set_mode(CAP_MODE_NOPRIV) reports failure when the
 * kernel refuses the prctl() calls it relies on, and that a refused
 * PR_SET_NO_NEW_PRIVS does not stop the bounding set from being dropped.
 *
 * Each scenario runs in a forked child, because a seccomp filter cannot
 * be removed once installed. Requires root (CAP_SETPCAP and CAP_SYS_ADMIN).
 */
#define _GNU_SOURCE
#include <endian.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

/* The low 32 bits of the 64-bit prctl() option argument. */
#if __BYTE_ORDER == __LITTLE_ENDIAN
#define ARG0_LOW offsetof(struct seccomp_data, args[0])
#else
#define ARG0_LOW (offsetof(struct seccomp_data, args[0]) + sizeof(__u32))
#endif

#define SKIPPED 77

static int deny_prctl(int deny_capbset_drop)
{
    struct sock_filter filter[] = {
	BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 0, 5),
	BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARG0_LOW),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_NO_NEW_PRIVS, 2, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
		 deny_capbset_drop ? PR_CAPBSET_DROP : PR_SET_NO_NEW_PRIVS, 1, 0),
	BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
	BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
	.len = sizeof(filter) / sizeof(filter[0]),
	.filter = filter,
    };
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

/* Returns 0 on pass, 1 on failure, SKIPPED if the filter cannot be set. */
static int scenario(int deny_capbset_drop)
{
    if (deny_prctl(deny_capbset_drop) != 0) {
	perror("PR_SET_SECCOMP");
	return SKIPPED;
    }
    if (cap_set_mode(CAP_MODE_NOPRIV) == 0) {
	fprintf(stderr, "NOPRIV reported success with %s denied\n",
		deny_capbset_drop ? "PR_CAPBSET_DROP and PR_SET_NO_NEW_PRIVS"
		: "PR_SET_NO_NEW_PRIVS");
	return 1;
    }
    if (!deny_capbset_drop && cap_get_bound(CAP_CHOWN) != 0) {
	fprintf(stderr, "bounding set not dropped after PR_SET_NO_NEW_PRIVS"
		" was denied\n");
	return 1;
    }
    return 0;
}

static int run(int deny_capbset_drop)
{
    int status;
    pid_t pid = fork();

    if (pid < 0) {
	perror("fork");
	return 1;
    }
    if (pid == 0) {
	_exit(scenario(deny_capbset_drop));
    }
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
	fprintf(stderr, "child did not exit normally\n");
	return 1;
    }
    return WEXITSTATUS(status);
}

int main(void)
{
    cap_flag_value_t setpcap = CAP_CLEAR;
    cap_t caps;
    int ok, a, b;

    caps = cap_get_proc();
    if (caps == NULL) {
	perror("cap_get_proc");
	return 1;
    }
    ok = cap_get_flag(caps, CAP_SETPCAP, CAP_PERMITTED, &setpcap) == 0
	&& setpcap == CAP_SET;
    if (cap_free(caps) != 0) {
	perror("cap_free");
	return 1;
    }
    if (!ok || cap_get_bound(CAP_CHOWN) != 1
	|| prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0) {
	printf("nopriv_reject_test: skipped (requires privileges)\n");
	return 0;
    }

    a = run(1);
    b = run(0);
    if (a == SKIPPED || b == SKIPPED) {
	printf("nopriv_reject_test: skipped (cannot install seccomp filter)\n");
	return 0;
    }
    if (a || b) {
	return 1;
    }
    printf("nopriv_reject_test: PASSED\n");
    return 0;
}
