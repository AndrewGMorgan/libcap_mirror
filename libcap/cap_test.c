#define _GNU_SOURCE
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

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
    cap_iab_t iab, same;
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
    same = cap_launcher_set_iab(launcher, NULL);
    if (same == NULL || cap_launcher_set_iab(launcher, same) != NULL ||
	cap_launcher_set_iab(launcher, same) != NULL) {
	printf("same iab was returned while still owned by launcher\n");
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
    {
	gid_t *groups = malloc(2 * sizeof(gid_t));

	if (groups == NULL) {
	    perror("failed to allocate groups");
	    fflush(stderr);
	    retval = -1;
	    goto drop_launcher;
	}
	groups[0] = 123;
	groups[1] = 456;
	if (cap_launcher_setgroups(launcher, 123, 2, groups) != 0) {
	    perror("failed to set launcher groups");
	    fflush(stderr);
	    free(groups);
	    retval = -1;
	    goto drop_launcher;
	}
	free(groups);
	if (launcher->ngroups != 2 || launcher->groups[0] != 123 ||
	    launcher->groups[1] != 456 || launcher->groups == groups) {
	    printf("launcher did not copy groups\n");
	    fflush(stdout);
	    retval = -1;
	    goto drop_launcher;
	}
	errno = 0;
	if (cap_launcher_setgroups(launcher, 0, -1, NULL) != -1 ||
	    errno != EINVAL) {
	    printf("launcher accepted negative ngroups\n");
	    fflush(stdout);
	    retval = -1;
	    goto drop_launcher;
	}
	errno = 0;
	if (cap_launcher_setgroups(launcher, 0, 1, NULL) != -1 ||
	    errno != EINVAL) {
	    printf("launcher accepted NULL groups\n");
	    fflush(stdout);
	    retval = -1;
	    goto drop_launcher;
	}
	if (cap_launcher_setgroups(launcher, 0, 0, NULL) != 0 ||
	    launcher->groups != NULL || launcher->ngroups != 0) {
	    printf("launcher failed to clear groups\n");
	    fflush(stdout);
	    retval = -1;
	    goto drop_launcher;
	}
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
    old_root = cap_proc_root(NULL);
    if (old_root == NULL || strcmp(old_root, "/proc") != 0) {
	printf("bad queried proc_root [%s]\n", old_root ? old_root : "NULL");
	fflush(stdout);
	retval = -1;
    }
    if (cap_free(old_root)) {
	perror("unable to free queried proc root");
	fflush(stderr);
	retval = -1;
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

/*
 * test_set_mode uses system calls that change nothing. The one to drop
 * the bad_bound value fails, as does the one to set no_new_privs if
 * bad_nnp is set, and the bad_capset'th call to capset.
 */
static long int bad_bound;
static int drops, nnps, capsets, bad_nnp, bad_capset;

static long int fake_syscall3(long int syscall_nr,
			      long int arg1, long int arg2, long int arg3)
{
    if (syscall_nr == SYS_capset && ++capsets == bad_capset) {
	errno = EACCES;
	return -1;
    }
    if (syscall_nr == SYS_prctl && arg1 == PR_CAPBSET_DROP) {
	drops++;
	if (arg2 == bad_bound) {
	    errno = EPERM;
	    return -1;
	}
    }
    return 0;
}

/*
 * This one is only expected to set no_new_privs and, if the test was
 * started with some raised, to clear the ambient capabilities.
 */
static long int fake_syscall6(long int syscall_nr,
			      long int arg1, long int arg2, long int arg3,
			      long int arg4, long int arg5, long int arg6)
{
    if (syscall_nr == SYS_prctl && arg1 == PR_CAP_AMBIENT
	&& arg2 == PR_CAP_AMBIENT_CLEAR_ALL) {
	return 0;
    }
    if (syscall_nr != SYS_prctl || arg1 != PR_SET_NO_NEW_PRIVS) {
	printf("test_set_mode: unexpected 6 argument system call: %ld(%ld, ...)\n",
	       syscall_nr, arg1);
	fflush(stdout);
	exit(1);
    }
    nnps++;
    if (bad_nnp) {
	errno = EINVAL;
	return -1;
    }
    return 0;
}

static int test_set_mode(void)
{
    static const struct {
	int bad_bound, bad_nnp, bad_capset, want, want_errno;
    } vs[] = {
	{ -1, 0, 0, 0, 0 },
	{ 0, 0, 0, -1, EPERM },
	{ CAP_SETPCAP, 0, 0, -1, EPERM },
	{ -1, 1, 0, -1, EINVAL },
	{ -1, 0, 2, -1, EACCES },
    };
    const int overrode = _libcap_overrode_syscalls;
    int i, retval = 0;

    _libcap_overrode_syscalls = 1;
    cap_set_syscall(fake_syscall3, fake_syscall6);
    for (i = 0; i < sizeof(vs)/sizeof(*vs); i++) {
	bad_bound = vs[i].bad_bound;
	bad_nnp = vs[i].bad_nnp;
	bad_capset = vs[i].bad_capset;
	drops = nnps = capsets = 0;
	errno = 0;
	int ret = cap_set_mode(CAP_MODE_NOPRIV);
	if (ret != vs[i].want || (ret && errno != vs[i].want_errno)) {
	    printf("test_set_mode[%d]: got=%d (errno=%d), want=%d (errno=%d)\n",
		   i, ret, errno, vs[i].want, vs[i].want_errno);
	    retval = -1;
	}
	if (drops != cap_max_bits() || nnps != 1 || capsets != 2) {
	    printf("test_set_mode[%d]: got drops=%d nnps=%d capsets=%d, want %d, 1 and 2\n",
		   i, drops, nnps, capsets, cap_max_bits());
	    retval = -1;
	}
    }
    cap_set_syscall(NULL, NULL);
    _libcap_overrode_syscalls = overrode;
    return retval;
}

/*
 * "all" adds to the unnamed capabilities listed with it, whatever the
 * order.
 */
static int test_all_in_list(void)
{
    static const char * const text[] = { "all,63=p", "63,all=p", NULL };
    int i, retval = 0;

    for (i = 0; text[i] != NULL; i++) {
	cap_flag_value_t named = CAP_CLEAR, unnamed = CAP_CLEAR;
	cap_t c = cap_from_text(text[i]);

	if (c == NULL) {
	    printf("cap_from_text(%s) failed\n", text[i]);
	    retval = -1;
	    continue;
	}
	if (cap_get_flag(c, CAP_CHOWN, CAP_PERMITTED, &named) ||
	    cap_get_flag(c, 63, CAP_PERMITTED, &unnamed) ||
	    named != CAP_SET || unnamed != CAP_SET) {
	    printf("cap_from_text(%s) lost a listed capability\n", text[i]);
	    retval = -1;
	}
	cap_free(c);
    }
    return retval;
}

/*
 * The text needs at least one clause. The empty set is "=".
 */
static int test_empty_text(void)
{
    static const char * const bad[] = { "", " ", " \t\n", NULL };
    static const char * const good[] = { "=", " = ", "all=", NULL };
    int i, retval = 0;

    for (i = 0; bad[i] != NULL; i++) {
	cap_t c;
	errno = 0;
	c = cap_from_text(bad[i]);
	if (c != NULL || errno != EINVAL) {
	    printf("cap_from_text(\"%s\") should fail with EINVAL\n", bad[i]);
	    cap_free(c);
	    retval = -1;
	}
    }
    for (i = 0; good[i] != NULL; i++) {
	cap_t c = cap_from_text(good[i]);
	if (c == NULL) {
	    printf("cap_from_text(\"%s\") failed\n", good[i]);
	    retval = -1;
	}
	cap_free(c);
    }
    return retval;
}

static int test_iab_text(void)
{
    static const char * const bad[] = {
       "!", "^", "%", "cap_chown,!", "cap_chown,", ",", NULL
    };
    static const char * const good[] = {
       "", "cap_chown", "!cap_chown", "^cap_chown,!%cap_setuid", NULL
    };
    int i, retval = 0;

    for (i = 0; bad[i] != NULL; i++) {
       cap_iab_t iab;
       errno = 0;
       iab = cap_iab_from_text(bad[i]);
       if (iab != NULL || errno != EINVAL) {
           printf("cap_iab_from_text(\"%s\") should fail with EINVAL\n",
                  bad[i]);
           cap_free(iab);
           retval = -1;
       }
    }
    for (i = 0; good[i] != NULL; i++) {
       cap_iab_t iab = cap_iab_from_text(good[i]);
       if (iab == NULL) {
           printf("cap_iab_from_text(\"%s\") failed\n", good[i]);
           retval = -1;
       }
       cap_free(iab);
    }
    return retval;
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
    printf("test_set_mode: being called\n");
    fflush(stdout);
    result = test_set_mode() | result;
    printf("test_all_in_list: being called\n");
    fflush(stdout);
    result = test_all_in_list() | result;
    printf("test_empty_text: being called\n");
    fflush(stdout);
    result = test_empty_text() | result;
    printf("test_iab_text: being called\n");
    fflush(stdout);
    result = test_iab_text() | result;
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
    printf("tested\n");
    fflush(stdout);

    if (result) {
	printf("cap_test FAILED\n");
	exit(1);
    }
    printf("cap_test PASS\n");
    exit(0);
}
