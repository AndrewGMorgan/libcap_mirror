#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "libcap.h"

static cap_value_t top;

static int cf(cap_value_t x)
{
    return top - x - 1;
}

static int test_cap_bits(void)
{
    static cap_value_t vs[] = {
	5, 6, 11, 12, 15, 16, 17, 38, 41, 63, 64, __CAP_MAXBITS+3, 0, -1
    };
    int failed = 0;
    cap_value_t i;
    for (i = 0; vs[i] >= 0; i++) {
	cap_value_t ans;

	top = vs[i];
	_binary_search(ans, cf, 0, __CAP_MAXBITS, -1);
	if (ans != top) {
	    if (top == 0 && ans == -1) {
		continue;
	    }
	    if (top > __CAP_MAXBITS && ans == -1) {
		continue;
	    }
	    printf("test_cap_bits miscompared [%d] top=%d - got=%d\n",
		   i, top, ans);
	    failed = -1;
	}
    }
    return failed;
}

static int test_cap_flags(void)
{
    cap_t c, d;
    cap_flag_t f = CAP_INHERITABLE, t;
    cap_value_t v;
    int retval = 0;

    c = cap_init();
    if (c == NULL) {
	printf("test_flags failed to allocate a set\n");
	return -1;
    }
    if (cap_compare(c, NULL) != -1) {
	printf("compare to NULL should give invalid\n");
	return -1;
    }
    if (cap_compare(NULL, c) != -1) {
	printf("compare with NULL should give invalid\n");
	return -1;
    }

    for (v = 0; v < __CAP_MAXBITS; v += 3) {
	if (cap_set_flag(c, CAP_INHERITABLE, 1, &v, CAP_SET)) {
	    printf("unable to set inheritable bit %d\n", v);
	    retval = -1;
	    goto drop_c;
	}
    }

    d = cap_dup(c);
    for (t = CAP_EFFECTIVE; t <= CAP_INHERITABLE; t++) {
	if (cap_fill(c, t, f)) {
	    printf("cap_fill failed %d -> %d\n", f, t);
	    retval = -1;
	    goto drop_d;
	}
	if (cap_clear_flag(c, f)) {
	    printf("cap_fill unable to clear flag %d\n", f);
	    retval = -1;
	    goto drop_d;
	}
	f = t;
    }
    if (cap_compare(c, d)) {
	printf("permuted cap_fill()ing failed to perform net no-op\n");
	retval = -1;
    }
    if (cap_fill_flag(NULL, CAP_EFFECTIVE, c, CAP_INHERITABLE) == 0) {
	printf("filling NULL flag should fail\n");
	retval = -1;
    }
    if (cap_fill_flag(d, CAP_PERMITTED, c, CAP_INHERITABLE) != 0) {
	perror("filling PERMITEED flag should work");
	retval = -1;
    }
    if (cap_fill_flag(c, CAP_PERMITTED, d, CAP_PERMITTED) != 0) {
	perror("filling PERMITTED flag from another cap_t should work");
	retval = -1;
    }
    if (cap_compare(c, d)) {
	printf("permuted cap_fill()ing failed to perform net no-op\n");
	retval = -1;
    }

drop_d:
    if (cap_free(d) != 0) {
	perror("failed to free d");
	retval = -1;
    }
drop_c:
    if (cap_free(c) != 0) {
	perror("failed to free c");
	retval = -1;
    }
    return retval;
}

static int test_short_bits(void)
{
    int result = 0;
    char *tmp;
    int n = asprintf(&tmp, "%d", __CAP_MAXBITS);
    if (n <= 0) {
	return -1;
    }
    if (strlen(tmp) > __CAP_NAME_SIZE) {
	printf("cap_to_text buffer size reservation needs fixing (%ld > %d)\n",
	       (long int)strlen(tmp), __CAP_NAME_SIZE);
	result = -1;
    }
    free(tmp);
    return result;
}

static int noop(void *data)
{
    return -1;
}

static int test_alloc(void)
{
    int retval = 0;
    cap_t c;
    cap_iab_t iab;
    cap_launch_t launcher;
    char *old_root;

    printf("test_alloc\n");
    fflush(stdout);

    c = cap_init();
    if (c == NULL) {
	perror("failed to allocate a cap_t");
	fflush(stderr);
	return -1;
    }

    iab = cap_iab_init();
    if (iab == NULL) {
	perror("failed to allocate a cap_iab_t");
	fflush(stderr);
	retval = -1;
	goto drop_c;
    }

    launcher = cap_func_launcher(noop);
    if (launcher == NULL) {
	perror("failde to allocate a launcher");
	fflush(stderr);
	retval = -1;
	goto drop_iab;
    }

    if (cap_launcher_set_chroot(launcher, "/tmp") != 0 ||
	cap_launcher_set_chroot(launcher, "/var") != 0 ||
	cap_launcher_set_chroot(launcher, NULL) != 0 ||
	cap_launcher_set_chroot(launcher, "/tmp") != 0) {
	printf("failed to update/clear launcher chroot\n");
	fflush(stdout);
	retval = -1;
	goto drop_launcher;
    }
    errno = 0;
    if (cap_launcher_set_iab(launcher, (cap_iab_t) c) != NULL || errno != EINVAL) {
	printf("launcher accepted invalid cap_iab_t\n");
	fflush(stdout);
	retval = -1;
	goto drop_launcher;
    }
    if (cap_launcher_set_iab(launcher, iab) != NULL) {
	printf("unable to replace iab in launcher\n");
	fflush(stdout);
	retval = -1;
	goto drop_iab;
    }

    iab = cap_launcher_set_iab(launcher, cap_iab_init());
    if (iab == NULL) {
	printf("unable to recover iab in launcher\n");
	fflush(stdout);
	retval = -1;
	goto drop_launcher;
    }

    old_root = cap_proc_root("blah");
    if (old_root != NULL) {
	printf("bad initial proc_root [%s]\n", old_root);
	fflush(stdout);
	retval = -1;
    }
    if (cap_free(old_root)) {
	perror("unable to free old proc root");
	fflush(stderr);
	retval = -1;
    }
    if (retval) {
	goto drop_launcher;
    }
    old_root = cap_proc_root("/proc");
    if (strcmp(old_root, "blah") != 0) {
	printf("bad proc_root value [%s]\n", old_root);
	fflush(stdout);
	retval = -1;
    }
    if (cap_free(old_root)) {
	perror("unable to free replacement proc root");
	fflush(stderr);
	retval = -1;
    }
    if (retval) {
	goto drop_launcher;
    }

drop_launcher:
    printf("test_alloc: drop_launcher\n");
    fflush(stdout);
    if (cap_free(launcher)) {
	perror("failed to free launcher");
	fflush(stderr);
	retval = -1;
    }

drop_iab:
    printf("test_alloc: drop_iab\n");
    fflush(stdout);
    if (!cap_free(2+(__u32 *) iab)) {
	printf("unable to recognize bad cap_iab_t pointer\n");
	fflush(stdout);
	retval = -1;
    }
    if (cap_free(iab)) {
	perror("failed to free iab");
	fflush(stderr);
	retval = -1;
    }

drop_c:
    printf("test_alloc: drop_cap\n");
    fflush(stdout);
    if (!cap_free(1+(__u32 *) c)) {
	printf("unable to recognize bad cap_t pointer\n");
	fflush(stdout);
	retval = -1;
    }
    if (cap_free(c)) {
	perror("failed to free c");
	fflush(stderr);
	retval = -1;
    }
    return retval;
}

static int test_copy_int(void)
{
    int retval = 0;
    cap_t c, d;
    char *ext;
    ssize_t size;

    /* NULL external set must fail closed, not dereference cap_ext. */
    errno = 0;
    if (cap_copy_int_check(NULL, 64) != NULL || errno != EINVAL) {
	printf("cap_copy_int_check(NULL) should fail with EINVAL\n");
	retval = -1;
    }

    c = cap_init();
    if (c == NULL) {
	perror("test_copy_int failed to allocate a set");
	return -1;
    }
    size = cap_size(c);
    ext = malloc(size);
    if (ext == NULL || cap_copy_ext(ext, c, size) != size) {
	printf("test_copy_int failed to export a set\n");
	free(ext);
	retval = -1;
	goto drop_c;
    }

    /* A valid external set still round-trips. */
    d = cap_copy_int_check(ext, size);
    if (d == NULL || cap_compare(c, d)) {
	printf("cap_copy_int_check(valid) should round-trip\n");
	retval = -1;
    }
    if (d != NULL && cap_free(d)) {
	perror("test_copy_int failed to free imported set");
	retval = -1;
    }

    /* Byte 4 is length_of_capset, after the 4-byte magic.  An
     * oversized value must be rejected, not silently truncated. */
    ext[4] = (char) 0xff;
    errno = 0;
    if (cap_copy_int(ext) != NULL || errno != EINVAL) {
	printf("cap_copy_int(oversized) should fail with EINVAL\n");
	retval = -1;
    }

    free(ext);
drop_c:
    if (cap_free(c)) {
	perror("test_copy_int failed to free set");
	retval = -1;
    }
    return retval;
}

static int test_prctl(void)
{
    int ret, retval=0;
    errno = 0;
    ret = cap_get_bound((cap_value_t) -1);
    if (ret != -1) {
	printf("cap_get_bound(-1) did not return error: %d\n", ret);
	retval = -1;
    } else if (errno != EINVAL) {
	perror("cap_get_bound(-1) errno != EINVAL");
	retval = -1;
    }
    return retval;
}

static int test_cap_from_name(void)
{
    cap_value_t v = -1;
    int retval = 0;
    static const char * const bad[] = {
	"cap_sys_admin=ep", "cap_sys_admin ", "21garbage", "0x15junk",
	"cap_sys_admin,cap_chown", "cap_nope", "", NULL
    };
    int i;

    if (cap_from_name("cap_sys_admin", &v) != 0 || v != CAP_SYS_ADMIN) {
	printf("cap_from_name(cap_sys_admin) failed\n");
	retval = -1;
    }
    if (cap_from_name("21", &v) != 0 || v != CAP_SYS_ADMIN) {
	printf("cap_from_name(21) failed\n");
	retval = -1;
    }
    for (i = 0; bad[i] != NULL; i++) {
	errno = 0;
	if (cap_from_name(bad[i], &v) != -1 || errno != EINVAL) {
	    printf("cap_from_name(%s) should fail with EINVAL\n", bad[i]);
	    retval = -1;
	}
    }
    errno = 0;
    if (cap_from_name(NULL, &v) != -1 || errno != EINVAL) {
	printf("cap_from_name(NULL) should fail with EINVAL\n");
	retval = -1;
    }
    return retval;
}

static int custom_syscall3_calls;
static int custom_syscall6_calls;
static int bound_drop_attempted;
static int fail_bound_drop;
static int fail_no_new_privs;

static long int test_syscall3(long int nr, long int a, long int b, long int c)
{
    custom_syscall3_calls++;
    if (nr == SYS_prctl && a == PR_CAPBSET_DROP) {
	bound_drop_attempted = 1;
	if (fail_bound_drop) {
	    errno = EPERM;
	    return -1;
	}
    }
    return syscall(nr, a, b, c);
}

static long int test_syscall6(long int nr, long int a, long int b, long int c,
			      long int d, long int e, long int f)
{
    custom_syscall6_calls++;
    if (fail_no_new_privs && nr == SYS_prctl && a == PR_SET_NO_NEW_PRIVS) {
	errno = EPERM;
	return -1;
    }
    return syscall(nr, a, b, c, d, e, f);
}

static int wait_child(pid_t child, const char *what)
{
    int status;
    while (waitpid(child, &status, 0) < 0) {
	if (errno != EINTR) {
	    printf("%s: waitpid failed: %s\n", what, strerror(errno));
	    return -1;
	}
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
	printf("%s: child status 0x%x\n", what, status);
	return -1;
    }
    return 0;
}

/*
 * Regression test for cap_set_syscall() and CAP_MODE_NOPRIV error
 * propagation. Note: if this test is ever linked with libpsx, the
 * first child passes even on unpatched code, because libpsx already
 * enables the override flag; the in-tree build links cap_test
 * without libpsx, which is the configuration where the bug lived.
 * Read probes (cap_get_ambient, cap_get_bound) bypass the custom
 * syscaller, so ambient probe failures need seccomp injection and
 * are not covered here.
 */
static int test_set_syscall(void)
{
    pid_t child;
    cap_t current;
    cap_flag_value_t setpcap;
    int have_bound = 0;
    cap_value_t c;

    child = fork();
    if (child == 0) {
	cap_t caps;
	custom_syscall3_calls = 0;
	custom_syscall6_calls = 0;
	fail_bound_drop = 0;
	fail_no_new_privs = 0;
	cap_set_syscall(test_syscall3, test_syscall6);
	caps = cap_get_proc();
	if (caps == NULL || cap_set_proc(caps) != 0 ||
	    cap_prctlw(PR_SET_NAME, (long int) "cap_test", 0, 0, 0, 0) != 0) {
	    _exit(2);
	}
	_exit(custom_syscall3_calls && custom_syscall6_calls ? 0 : 3);
    }
    if (child < 0 || wait_child(child, "cap_set_syscall handlers") != 0) {
	printf("cap_set_syscall() handlers were not used\n");
	return -1;
    }

    current = cap_get_proc();
    if (current == NULL ||
	cap_get_flag(current, CAP_SETPCAP, CAP_PERMITTED, &setpcap) != 0) {
	cap_free(current);
	return -1;
    }
    cap_free(current);
    for (c = 0; ; c++) {
	int bound = cap_get_bound(c);
	if (bound < 0) {
	    if (errno != EINVAL) {
		printf("cap_get_bound probe failed: %s, skipping "
		       "NOPRIV checks\n", strerror(errno));
	    }
	    break;
	}
	if (bound) {
	    have_bound = 1;
	    break;
	}
    }
    if (!setpcap || !have_bound) {
	printf("no permitted CAP_SETPCAP or bounding bit, skipping "
	       "NOPRIV checks\n");
	return 0;
    }

    child = fork();
    if (child == 0) {
	int ret;
	bound_drop_attempted = 0;
	fail_bound_drop = 1;
	fail_no_new_privs = 0;
	cap_set_syscall(test_syscall3, test_syscall6);
	errno = 0;
	ret = cap_set_mode(CAP_MODE_NOPRIV);
	_exit(ret == -1 && errno == EPERM && bound_drop_attempted ? 0 : 4);
    }
    if (child < 0 || wait_child(child, "NOPRIV bound drop") != 0) {
	printf("CAP_MODE_NOPRIV ignored a bounding drop failure\n");
	return -1;
    }

    child = fork();
    if (child == 0) {
	int ret;
	bound_drop_attempted = 0;
	fail_bound_drop = 0;
	fail_no_new_privs = 1;
	cap_set_syscall(test_syscall3, test_syscall6);
	errno = 0;
	ret = cap_set_mode(CAP_MODE_NOPRIV);
	_exit(ret == -1 && errno == EPERM && bound_drop_attempted ? 0 : 5);
    }
    if (child < 0 || wait_child(child, "NOPRIV no_new_privs") != 0) {
	printf("CAP_MODE_NOPRIV ignored a no_new_privs failure\n");
	return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    int result = 0;

    printf("test_cap_bits: being called\n");
    fflush(stdout);
    result = test_cap_bits() | result;
    printf("test_cap_flags: being called\n");
    fflush(stdout);
    result = test_cap_flags() | result;
    printf("test_short_bits: being called\n");
    fflush(stdout);
    result = test_short_bits() | result;
    printf("test_alloc: being called\n");
    fflush(stdout);
    result = test_alloc() | result;
    printf("test_copy_int: being called\n");
    fflush(stdout);
    result = test_copy_int() | result;
    printf("test_prctl: being called\n");
    fflush(stdout);
    result = test_prctl() | result;
    printf("test_cap_from_name: being called\n");
    fflush(stdout);
    result = test_cap_from_name() | result;
    printf("test_set_syscall: being called\n");
    fflush(stdout);
    result = test_set_syscall() | result;
    printf("tested\n");
    fflush(stdout);

    if (result) {
	printf("cap_test FAILED\n");
	exit(1);
    }
    printf("cap_test PASS\n");
    exit(0);
}
