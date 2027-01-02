/*
 * Copyright (c) 2019 Andrew G. Morgan <morgan@kernel.org>
 *
 * This test inlines the pam_cap module and runs test vectors against
 * it.
 */

#define _DEFAULT_SOURCE

#include <stdarg.h>
#include <stdio.h>
#include <syslog.h>
#include <unistd.h>
#include <sys/types.h>

/* Capture what the module logs, instead of sending it to syslog. */
static int logged;
static char last_log[1024];

static void test_vsyslog(int priority, const char *format, va_list args) {
    vsnprintf(last_log, sizeof(last_log), format, args);
    logged++;
}
#define vsyslog test_vsyslog

#include "./pam_cap.c"

const char *test_groups[] = {
    "root", "one", "two", "three", "four", "five", "six", "seven"
};
#define n_groups sizeof(test_groups)/sizeof(*test_groups)

/* DO NOT DEFINE zeta (IT WILL CAUSE A TEST TO FAIL) */
const char *test_users[] = {
    "root", "alpha", "beta", "gamma", "delta"
};
#define n_users sizeof(test_users)/sizeof(*test_users)

/* Note about memberships:
 *
 *  user gid   suppl groups
 *  root  root
 *  alpha one   two
 *  beta  two   three four
 *  gamma three four five six
 *  delta four  five six seven [eight]
 */

static const char *test_user;

int pam_get_user(pam_handle_t *pamh, const char **user, const char *prompt) {
    *user = test_user;
    if (*user == NULL) {
	return PAM_CONV_AGAIN;
    }
    return PAM_SUCCESS;
}

int pam_get_item(const pam_handle_t *pamh, int item_type, const void **item) {
    if (item_type != PAM_USER) {
	errno = EINVAL;
	return -1;
    }
    *item = test_user;
    return 0;
}

int pam_set_data(pam_handle_t *pamh, const char *module_data_name, void *data,
		 void (*cleanup)(pam_handle_t *pamh, void *data,
				 int error_status)) {
    if (cleanup != iab_apply) {
	errno = EINVAL;
	return -1;
    }
    cap_free(data);
    return -1;
}

int getgrouplist(const char *user, gid_t group, gid_t *groups, int *ngroups) {
    int i,j;
    for (i = 0; i < n_users; i++) {
	if (strcmp(user, test_users[i]) == 0) {
	    *ngroups = i+1;
	    break;
	}
    }
    if (i == n_users) {
	return -1;
    }
    groups[0] = i;
    for (j = 1; j < *ngroups; j++) {
	groups[j] = i+j;
    }
    return *ngroups;
}

static struct group gr;
struct group *getgrgid(gid_t gid) {
    if (gid >= n_groups) {
	errno = EINVAL;
	return NULL;
    }
    gr.gr_name = strdup(test_groups[gid]);
    return &gr;
}

static struct passwd pw;
struct passwd *getpwnam(const char *name) {
    int i;
    for (i = 0; i < n_users; i++) {
	if (strcmp(name, test_users[i]) == 0) {
	    pw.pw_gid = i;
	    return &pw;
	}
    }
    return NULL;
}

/* we'll use these to keep track of the three vectors - only use
   lowest 64 bits */

#define A 0
#define B 1
#define I 2

/*
 * load_vectors caches a copy of the lowest 64 bits of the inheritable
 * cap vectors
 */
static void load_vectors(unsigned long int bits[3]) {
    memset(bits, 0, 3*sizeof(unsigned long int));
    cap_t prev = cap_get_proc();
    int i;
    for (i = 0; i < 64; i++) {
	unsigned long int mask = (1ULL << i);
	int v = cap_get_bound(i);
	if (v < 0) {
	    break;
	}
	bits[B] |= v ? mask : 0;
	cap_flag_value_t u;
	if (cap_get_flag(prev, i, CAP_INHERITABLE, &u) != 0) {
	    break;
	}
	bits[I] |= u ? mask : 0;
	v = cap_get_ambient(i);
	if (v > 0) {
	    bits[A] |= mask;
	}
    }
    cap_free(prev);
}

struct vargs {
    struct pam_cap_s cs;
    const char *args[5];
};

static int test_arg_parsing(void) {
    static struct vargs vs[] = {
	{
	    { 1, 0, 0, 0, 0, NULL, NULL, NULL },
	    { "debug", NULL }
	},
	{
	    { 0, 1, 0, 0, 0, NULL, NULL, NULL },
	    { "keepcaps", NULL }
	},
	{
	    { 0, 0, 1, 0, 0, NULL, NULL, NULL },
	    { "autoauth", NULL }
	},
	{
	    { 1, 0, 1, 0, 0, NULL, NULL, NULL },
	    { "autoauth", "debug", NULL }
	},
	{
	    { 0, 0, 0, 0, 0, NULL, "/over/there", NULL },
	    { "config=/over/there", NULL }
	},
	{
	    { 0, 0, 0, 0, 0, NULL, NULL, "^cap_setfcap" },
	    { "default=^cap_setfcap", NULL }
	},
	{
	    { 0, 0, 0, 1, 0, NULL, NULL, NULL },
	    { "defer", NULL }
	},
	{
	    { 0, 0, 0, 0, 1, NULL, NULL, NULL },
	    { "nonuser", NULL }
	},
	{
	    { 0, 0, 0, 0, 0, NULL, NULL, NULL },
	    { NULL }
	}
    };
    int i;

    for (i=0; ; i++) {
	int argc;
	const char **argv;
	struct vargs *v;

	v = &vs[i];
	argv = v->args;

	for (argc = 0; argv[argc] != NULL; argc++);

	struct pam_cap_s cs;
	parse_args(argc, argv, &cs);

	if (cs.debug != v->cs.debug) {
	    printf("test_arg_parsing[%d]: debug=%d, wanted debug=%d\n",
		   i, cs.debug, v->cs.debug);
	    return 1;
	}
	if (cs.keepcaps != v->cs.keepcaps) {
	    printf("test_arg_parsing[%d]: keepcaps=%d, wanted keepcaps=%d\n",
		   i, cs.keepcaps, v->cs.keepcaps);
	    return 1;
	}
	if (cs.autoauth != v->cs.autoauth) {
	    printf("test_arg_parsing[%d]: autoauth=%d, wanted autoauth=%d\n",
		   i, cs.autoauth, v->cs.autoauth);
	    return 1;
	}
	if (cs.conf_filename != v->cs.conf_filename &&
	    strcmp(cs.conf_filename, v->cs.conf_filename)) {
	    printf("test_arg_parsing[%d]: conf_filename=[%s], wanted=[%s]\n",
		   i, cs.conf_filename, v->cs.conf_filename);
	    return 1;
	}
	if (cs.fallback != v->cs.fallback &&
	    strcmp(cs.fallback, v->cs.fallback)) {
	    printf("test_arg_parsing[%d]: fallback=[%s], wanted=[%s]\n",
		   i, cs.fallback, v->cs.fallback);
	    return 1;
	}

	if (argc == 0) {
	    break;
	}
    }
    return 0;
}

static int test_config(const void *contents, size_t length,
		       const char *want, const char *label) {
    char filename[] = "./config-test.XXXXXX";
    char *iab_text = NULL;
    FILE *config;
    int fd, status = 1;

    fd = mkstemp(filename);
    if (fd < 0) {
	perror("mkstemp");
	return 1;
    }
    config = fdopen(fd, "w");
    if (config == NULL) {
	perror("fdopen");
	close(fd);
	goto done;
    }

    if (fwrite(contents, 1, length, config) != length) {
	goto write_error;
    }
    if (fclose(config) != 0) {
	config = NULL;
	perror("fclose");
	goto done;
    }
    config = NULL;

    iab_text = read_capabilities_for_user("alpha", filename, 1, NULL, 0);
    if (iab_text == NULL || strcmp(iab_text, want) != 0) {
	printf("%s parsing error: got=%s, want=%s\n", label,
	       iab_text == NULL ? "<null>" : iab_text, want);
	goto done;
    }
    status = 0;
    goto done;

write_error:
    perror("writing capability.conf test");
    fclose(config);
    config = NULL;

done:
    free(iab_text);
    if (unlink(filename) != 0) {
	perror("unlink");
	status = 1;
    }
    return status;
}

/* Verify record framing and binary-input failure behavior. */
static int test_config_lines(void) {
    static const char long_tail[] =
	"^cap_setuid alpha\ncap_chown alpha\r\n";
    static const char bare_cr[] =
	"^cap_setuid nobody\rnone alpha\r";
    static const char embedded_nul[] =
	"none nobody\0 alpha\n^cap_setuid alpha\n";
    static const char no_newline[] = "cap_chown alpha";
    static const struct {
	const char *rules, *label;
    } comments[] = {
	{ "^cap_setuid beta # not for alpha\ncap_chown alpha\n",
	  "name in a trailing comment" },
	{ "^cap_setuid beta #2 * 3 hosts\ncap_chown alpha\n",
	  "wildcard in a trailing comment" },
	{ "^cap_setuid beta #alpha @one\ncap_chown alpha\n",
	  "names right after the comment mark" },
	{ "^cap_setuid beta# alpha *\ncap_chown alpha\n",
	  "comment mark at the end of a name" },
	{ "^cap_setuid #alpha\ncap_chown alpha\n",
	  "comment instead of names" },
	{ "^cap_setuid# not for alpha *\ncap_chown alpha\n",
	  "comment mark at the end of the IAB" },
	{ "^cap_setuid\ncap_chown alpha# the admin\n",
	  "name before the comment mark" },
	{ NULL, NULL }
    };
    static const char oversized_tail[] =
	"\n^cap_setuid alpha\n";
    char *contents;
    size_t length, prefix;
    int i, status;

    for (i = 0; comments[i].rules != NULL; i++) {
	if (test_config(comments[i].rules, strlen(comments[i].rules),
			"cap_chown", comments[i].label)) {
	    return 1;
	}
    }

    prefix = 4095;
    length = prefix + sizeof(long_tail) - 1;
    contents = malloc(length);
    if (contents == NULL) {
	return 1;
    }
    contents[0] = '#';
    memset(contents + 1, 'X', prefix - 1);
    memcpy(contents + prefix, long_tail, sizeof(long_tail) - 1);
    status = test_config(contents, length, "cap_chown", "long comment");
    free(contents);
    if (status) {
	return status;
    }

    if (test_config(bare_cr, sizeof(bare_cr) - 1, "none", "bare CR")) {
	return 1;
    }
    if (test_config(embedded_nul, sizeof(embedded_nul) - 1,
		    "none", "embedded NUL")) {
	return 1;
    }
    if (test_config(no_newline, sizeof(no_newline) - 1,
		    "cap_chown", "final line without newline")) {
	return 1;
    }

    prefix = 4096;
    length = prefix + sizeof(oversized_tail) - 1;
    contents = malloc(length);
    if (contents == NULL) {
	return 1;
    }
    memset(contents, 'X', prefix);
    memcpy(contents, "cap_chown ", sizeof("cap_chown ") - 1);
    memcpy(contents + prefix, oversized_tail, sizeof(oversized_tail) - 1);
    status = test_config(contents, length, "none", "oversized rule");
    free(contents);
    return status;
}

/*
 * Verify that "@name" in a rule only ever refers to the group of that
 * name. A PAM_USER that is spelled the same way, which "nonuser" lets
 * through without any account, must not be given the group's rule.
 */
static int test_group_token(void) {
    static const char rules[] = "cap_chown @one\ncap_kill lookalike\n";
    static struct {
	const char *user;
	int unknown_user_ok;
	const char *want;
    } vs[] = {
	{ "alpha", 0, "cap_chown" },	/* a member of group "one" */
	{ "lookalike", 1, "cap_kill" },	/* no account, matched by name */
	{ "@one", 1, NULL },		/* no account, named like the group */
	{ "@one", 0, NULL },
	{ "one", 1, NULL },
	{ NULL, 0, NULL }
    };
    char filename[] = "./config-test.XXXXXX";
    int fd, i, status = 0;
    FILE *config;

    fd = mkstemp(filename);
    config = fd < 0 ? NULL : fdopen(fd, "w");
    if (config == NULL) {
	perror("unable to create config file");
	return 1;
    }
    fputs(rules, config);
    fclose(config);

    for (i = 0; vs[i].user != NULL; i++) {
	char *got = read_capabilities_for_user(vs[i].user, filename,
					       vs[i].unknown_user_ok, NULL, 0);
	if ((got == NULL) != (vs[i].want == NULL) ||
	    (got != NULL && strcmp(got, vs[i].want) != 0)) {
	    printf("test_group_token[%d]: user=%s got=%s, want=%s\n",
		   i, vs[i].user, got == NULL ? "<null>" : got,
		   vs[i].want == NULL ? "<null>" : vs[i].want);
	    status = 1;
	}
	free(got);
    }
    unlink(filename);
    return status;
}

/* Verify which users "autoauth" accepts when no config rule matches. */
static int test_autoauth(void) {
    static struct {
	const char *user;
	const char *args[4];
	int want;
    } vs[] = {
	{ "alpha", { "config=/dev/null", NULL }, PAM_IGNORE },
	{ "alpha", { "config=/dev/null", "autoauth", NULL }, PAM_SUCCESS },
	{ "alpha", { "config=/dev/null", "autoauth", "nonuser", NULL },
	  PAM_SUCCESS },
	{ "zeta", { "config=/dev/null", NULL }, PAM_IGNORE },
	{ "zeta", { "config=/dev/null", "nonuser", NULL }, PAM_IGNORE },
	{ "zeta", { "config=/dev/null", "autoauth", NULL }, PAM_IGNORE },
	{ "zeta", { "config=/dev/null", "autoauth", "nonuser", NULL },
	  PAM_SUCCESS },
	{ NULL, { NULL }, 0 }
    };
    /* The pam_get_user() above ignores the handle, but it can't be NULL. */
    pam_handle_t *pamh = (pam_handle_t *) vs;
    int i, status = 0;

    for (i = 0; vs[i].user != NULL; i++) {
	int argc, got;

	for (argc = 0; vs[i].args[argc] != NULL; argc++);

	test_user = vs[i].user;
	got = pam_sm_authenticate(pamh, 0, argc, vs[i].args);
	if (got != vs[i].want) {
	    printf("test_autoauth[%d]: user=%s got=%d, want=%d\n",
		   i, vs[i].user, got, vs[i].want);
	    status = 1;
	}
    }
    test_user = NULL;
    return status;
}

/*
 * Verify that problems which keep a config rule from being used are
 * logged, but only with the "debug" module argument.
 */
static int test_debug_logging(void) {
    struct {
	const char *config;	/* NULL if args[0] already sets config= */
	const char *args[4];
	const char *want;	/* NULL if nothing should be logged */
    } vs[] = {
	{ NULL, { "config=/dev/null", NULL }, NULL },
	{ NULL, { "config=./no-such.conf", NULL }, "unable to open" },
	{ NULL, { "config=./incapable.conf", NULL }, "world writable" },
	{ "cap_chown beta\n", { NULL }, NULL },
	{ "# \001\ncap_chown beta\n", { NULL }, NULL },
	{ "cap_kill \001\n!cap_chown alpha\n", { NULL }, "invalid record" },
	{ "cap_no_such alpha\n", { NULL }, "unable to parse" },
	/* The pam_set_data() above always fails. */
	{ "cap_chown alpha\n", { NULL, "defer", NULL }, "unable to defer" },
	{ NULL, { NULL }, NULL }
    };
    pam_handle_t *pamh = (pam_handle_t *) vs;	/* ignored, but not NULL */
    int i, debug, status = 0;

    test_user = "alpha";
    for (i = 0; vs[i].config != NULL || vs[i].args[0] != NULL; i++) {
	char config[] = "config=./config-test.XXXXXX", *filename = config + 7;
	int argc = 1;

	if (vs[i].config != NULL) {
	    int fd = mkstemp(filename);
	    FILE *f = fd < 0 ? NULL : fdopen(fd, "w");
	    const char *c;
	    if (f == NULL) {
		perror("unable to create config file");
		exit(1);
	    }
	    for (c = vs[i].config; *c; c++) {
		fputc(*c == '\001' ? '\0' : *c, f);	/* \001 is for NUL */
	    }
	    fclose(f);
	    vs[i].args[0] = config;
	}
	while (vs[i].args[argc] != NULL) {
	    argc++;
	}

	for (debug = 0; debug < 2; debug++) {
	    const char *want = debug ? vs[i].want : NULL;

	    if (debug) {
		vs[i].args[argc++] = "debug";
	    }
	    logged = 0;
	    last_log[0] = '\0';
	    if (pam_sm_setcred(pamh, PAM_ESTABLISH_CRED, argc, vs[i].args)
		== PAM_SYSTEM_ERR) {
		printf("test_debug_logging[%d]: debug=%d setcred failed\n",
		       i, debug);
		status = 1;
	    }
	    if (logged != (want != NULL) ||
		(want != NULL && strstr(last_log, want) == NULL)) {
		printf("test_debug_logging[%d]: debug=%d logged=%d [%s],"
		       " want=[%s]\n", i, debug, logged, last_log,
		       want == NULL ? "" : want);
		status = 1;
	    }
	}
	if (vs[i].config != NULL) {
	    unlink(filename);
	}
    }
    test_user = NULL;
    return status;
}

/*
 * args: user a b i config-args...
 */
int main(int argc, char *argv[]) {
    unsigned long int before[3], change[3], after[3];

    if (test_arg_parsing()) {
	printf("failed to parse arguments\n");
	exit(1);
    }
    if (read_capabilities_for_user("alpha", "/dev/null", 1, NULL, 0) != NULL) {
	printf("/dev/null should return no capabilities\n");
	exit(1);
    }
    if (read_capabilities_for_user("unknown", "capability.conf", 0, NULL, 0) != NULL) {
	printf("capability.conf should return no capabilities for unknown\n");
	exit(1);
    }
    char *iab_text = read_capabilities_for_user("alpha", "./incapable.conf", 1, NULL, 0);
    if (iab_text != NULL) {
	printf("./incapable.conf is world writable and should grant no capabilities: got=%s\n",
	       iab_text);
	free(iab_text);
	exit(1);
    }
    iab_text = read_capabilities_for_user("zeta", "./sudotest.conf", 0, NULL, 0);
    if (iab_text != NULL) {
	printf("./sudotest.conf should grant (zeta a non-user) no capabilities: got=%s\n",
	       iab_text);
	free(iab_text);
	exit(1);
    }
    iab_text = read_capabilities_for_user("zeta", "./sudotest.conf", 1, NULL, 0);
    if (iab_text == NULL) {
	printf("./sudotest.conf should grant (zeta a non-user) capabilities: got=NULL\n");
	free(iab_text);
	exit(1);
    }
    if (strcmp("^cap_setgid,!cap_setuid", iab_text) != 0) {
	printf("for zeta, want=[^cap_setgid,!cap_setuid] got=[%s]\n", iab_text);
	free(iab_text);
	exit(1);
    }
    free(iab_text);
    if (test_config_lines()) {
	exit(1);
    }
    if (test_group_token()) {
	exit(1);
    }
    if (test_autoauth()) {
	exit(1);
    }
    if (test_debug_logging()) {
	exit(1);
    }

    /*
     * Start out with a cleared inheritable set.
     */
    cap_t orig = cap_get_proc();
    cap_clear_flag(orig, CAP_INHERITABLE);
    cap_set_proc(orig);

    if (getuid() != 0) {
	cap_free(orig);
	printf("test_pam_cap: OK! (Skipping privileged tests (uid!=0))\n");
	exit(0);
    }
    if (argc == 1) {
	printf("test_pam_cap: OK (kick the tires test)\n");
	exit(0);
    }

    change[A] = strtoul(argv[2], NULL, 0);
    change[B] = strtoul(argv[3], NULL, 0);
    change[I] = strtoul(argv[4], NULL, 0);

    void* args_for_pam = argv+4;

    int status = pam_sm_authenticate(NULL, 0, argc-4,
				     (const char **) args_for_pam);
    if (status != PAM_INCOMPLETE) {
	printf("failed to recognize no username\n");
	exit(1);
    }

    test_user = argv[1];

    status = pam_sm_authenticate(NULL, 0, argc-4, (const char **) args_for_pam);
    if (status == PAM_IGNORE) {
	if (strcmp(test_user, "root") == 0) {
	    exit(0);
	}
	printf("unconfigured non-root user: %s\n", test_user);
	exit(1);
    }
    if (status != PAM_SUCCESS) {
	printf("failed to recognize username\n");
	exit(1);
    }

    /* Now it is time to execute the credential setting */
    load_vectors(before);

    status = pam_sm_setcred(NULL, PAM_ESTABLISH_CRED, argc-4,
			    (const char **) args_for_pam);

    load_vectors(after);

    printf("before: A=0x%016lx B=0x%016lx I=0x%016lx\n",
	   before[A], before[B], before[I]);

    long unsigned int dA = before[A] ^ after[A];
    long unsigned int dB = before[B] ^ after[B];
    long unsigned int dI = before[I] ^ after[I];

    printf("diff  : A=0x%016lx B=0x%016lx I=0x%016lx\n", dA, dB, dI);
    printf("after : A=0x%016lx B=0x%016lx I=0x%016lx\n",
	   after[A], after[B], after[I]);

    int failure = 0;
    if (after[A] != change[A]) {
	printf("Ambient set error: got=0x%016lx, want=0x%016lx\n",
	       after[A], change[A]);
	failure = 1;
    }
    if (dB != change[B]) {
	printf("Bounding set error: got=0x%016lx, want=0x%016lx\n",
	       after[B], before[B] ^ change[B]);
	failure = 1;
    }
    if (after[I] != change[I]) {
	printf("Inheritable set error: got=0x%016lx, want=0x%016lx\n",
	       after[I], change[I]);
	failure = 1;
    }

    exit(failure);
}
