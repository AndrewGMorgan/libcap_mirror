/*
 * Copyright (c) 1999,2007,2019-21,2026 Andrew G. Morgan <morgan@kernel.org>
 *
 * The purpose of this module is to enforce inheritable, bounding and
 * ambient capability sets for a specified user.
 */

/* #define PAM_DEBUG */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <sys/capability.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <security/pam_modules.h>
#include <security/_pam_macros.h>

#define USER_CAP_FILE           "/etc/security/capability.conf"
#define CAP_FILE_BUFFER_SIZE    4096
#define CAP_FILE_DELIMITERS     " \t\n"

#define CAP_FILE_EOF            0
#define CAP_FILE_LINE           1
#define CAP_FILE_INVALID       -1

/*
 * pam_cap_s is used to summarize argument values in a parsed form.
 */
struct pam_cap_s {
    int debug;
    int keepcaps;
    int autoauth;
    int defer;
    int unknown_user_ok;
    const char *user;
    const char *conf_filename;
    const char *fallback;
    pam_handle_t *pamh;
};

/* log errors */

static void _pam_log(int err, const char *format, ...)
{
    va_list args;

    va_start(args, format);
    openlog("pam_cap", LOG_CONS|LOG_PID, LOG_AUTH);
    vsyslog(err, format, args);
    va_end(args);
    closelog();
}

/*
 * load_groups obtains the list of all the groups associated with the
 * requested user: gid and supplemental groups. It returns 0 on
 * success, 1 if the user is unknown, and -1 if the groups could not
 * be obtained.
 */
static int load_groups(const char *user, char ***groups, int *groups_n)
{
    struct passwd *pwd;
    gid_t *grps = NULL;
    int ngrps = 32;
    int capacity = ngrps;
    int ret;

    *groups = NULL;
    *groups_n = 0;

    pwd = getpwnam(user);
    if (pwd == NULL) {
	return 1;
    }

    grps = calloc(capacity, sizeof(gid_t));
    if (grps == NULL) {
	return -1;
    }

    ret = getgrouplist(user, pwd->pw_gid, grps, &ngrps);
    if (ret < 1) {
	free(grps);
	if (ngrps <= capacity) {
	    return -1;
	}
	gid_t *tmp = calloc(ngrps, sizeof(gid_t));
	if (tmp == NULL) {
	    return -1;
	}
	grps = tmp;

	/* getgrouplist() reported the required size; retry once. */
	ret = getgrouplist(user, pwd->pw_gid, grps, &ngrps);
	if (ret < 1) {
	    free(grps);
	    return -1;
	}
    }

    *groups = calloc(ngrps, sizeof(char *));
    if (*groups == NULL) {
	free(grps);
	return -1;
    }
    int g_n = 0, i;
    for (i = 0; i < ngrps; i++) {
	const struct group *g = getgrgid(grps[i]);
	if (g == NULL) {
	    continue;
	}
	D(("noting [%s] is a member of [%s]", user, g->gr_name));
	(*groups)[g_n] = strdup(g->gr_name);
	if ((*groups)[g_n] == NULL) {
	    D(("failed to copy group name"));
	    while (g_n-- > 0) {
		memset((*groups)[g_n], 0, strlen((*groups)[g_n]));
		_pam_drop((*groups)[g_n]);
	    }
	    _pam_drop(*groups);
	    free(grps);
	    return -1;
	}
	g_n++;
    }

    free(grps);
    *groups_n = g_n;
    return 0;
}

/*
 * Read one complete configuration record without allowing fragments of
 * oversized or binary input to become independent capability rules.
 */
static int read_capability_line(FILE *cap_file, char *buffer, size_t size)
{
    size_t used = 0;
    int c, invalid = 0;

    while ((c = fgetc(cap_file)) != EOF) {
	if (c == '\n') {
	    break;
	}
	if (c == '\r') {
	    c = fgetc(cap_file);
	    if (c != '\n' && c != EOF && ungetc(c, cap_file) == EOF) {
		invalid = 1;
	    }
	    break;
	}
	if (c == '\0' || used + 1 >= size) {
	    invalid = 1;
	    continue;
	}
	buffer[used++] = c;
    }
    buffer[used] = '\0';

    if (c == EOF && ferror(cap_file)) {
	return CAP_FILE_INVALID;
    }
    if (c == EOF && used == 0 && !invalid) {
	return CAP_FILE_EOF;
    }
    return invalid ? CAP_FILE_INVALID:CAP_FILE_LINE;
}

/* obtain the desired IAB capabilities for the current user */

static char *read_capabilities_for_user(const char *user, const char *source,
					int unknown_user_ok,
					const char *fallback, int debug)
{
    char *cap_string = NULL;
    char buffer[CAP_FILE_BUFFER_SIZE], *line;
    char **groups;
    int groups_n, status;
    FILE *cap_file;

    status = load_groups(user, &groups, &groups_n);
    if (status < 0) {
	D(("failed to load the groups of user [%s]", user));
	return NULL;
    }
    if (status > 0) {
	D(("unknown user [%s] so no groups", user));
	if (!unknown_user_ok) {
	    return NULL;
	}
    }

    cap_file = fopen(source, "r");
    if (cap_file == NULL) {
	D(("failed to open capability file"));
	if (debug) {
	    _pam_log(LOG_ERR, "unable to open config file %s: %s", source,
		     strerror(errno));
	}
	goto defer;
    }
    /*
     * In all cases other than "/dev/null", the config file should not
     * be world writable. We do not check for ownership limitations or
     * group write restrictions as these represent legitimate local
     * administration choices. Especially in a system operating in
     * CAP_MODE_PURE1E.
     */
    if (strcmp(source, "/dev/null") != 0) {
	struct stat sb;
	D(("validate filehandle [for opened %s] does not point to a world"
	   " writable file", source));
	if (fstat(fileno(cap_file), &sb) != 0) {
	    D(("unable to fstat config file: %d", errno));
	    if (debug) {
		_pam_log(LOG_ERR, "ignoring config file %s: unable to fstat: %s",
			 source, strerror(errno));
	    }
	    goto close_out_file;
	}
	if ((sb.st_mode & S_IWOTH) != 0) {
	    D(("open failed [%s] is world writable test: security hole",
	       source));
	    if (debug) {
		_pam_log(LOG_ERR, "ignoring config file %s: world writable",
			 source);
	    }
	    goto close_out_file;
	}
    }

    int found_one = 0, line_status;
    while (!found_one &&
	   (line_status = read_capability_line(cap_file, buffer,
					      sizeof(buffer))) != CAP_FILE_EOF) {
	const char *cap_text;
	line = buffer;

	char *next = NULL;
	cap_text = strtok_r(line, CAP_FILE_DELIMITERS, &next);

	if (cap_text == NULL) {
	    D(("empty line"));
	    if (line_status == CAP_FILE_INVALID) {
		cap_string = strdup("none");
		break;
	    }
	    continue;
	}
	if (*cap_text == '#') {
	    D(("comment line"));
	    continue;
	}
	if (line_status == CAP_FILE_INVALID) {
	    D(("invalid configuration line - using restrictive fallback"));
	    cap_string = strdup("none");
	    break;
	}

	/* a '#' after the IAB starts a comment, it holds no names */
	if (strchr(cap_text, '#') != NULL) {
	    D(("comment right after the IAB - no names"));
	    continue;
	}
	if (next != NULL) {
	    next[strcspn(next, "#")] = '\0';
	}

	/*
	 * Explore whether any of the ids are a match for the current
	 * user.
	 */
	while ((line = strtok_r(next, CAP_FILE_DELIMITERS, &next))) {
	    if (strcmp("*", line) == 0) {
		D(("wildcard matched"));
		found_one = 1;
		break;
	    }

	    /* "@name" is only ever a group, never a user of that name */
	    if (line[0] != '@') {
		if (strcmp(user, line) == 0) {
		    D(("exact match for user"));
		    found_one = 1;
		    break;
		}
		D(("user [%s] is not [%s] - skipping", user, line));
		continue;
	    }

	    int i;
	    for (i=0; i < groups_n; i++) {
		const char *g = groups[i];
		if (g != NULL && !strcmp(g, line+1)) {
		    D(("user group matched [%s]", line));
		    found_one = 1;
		    break;
		}
	    }
	    if (found_one) {
		break;
	    }
	}

	if (found_one) {
	    cap_string = strdup(cap_text);
	    D(("user [%s] matched - caps are [%s]", user, cap_string));
	}

	cap_text = NULL;
	line = NULL;
    }
    if (line_status == CAP_FILE_INVALID && debug) {
	_pam_log(LOG_ERR, "invalid record in config file %s: using [none]",
		 source);
    }

close_out_file:
    fclose(cap_file);

defer:
    memset(buffer, 0, sizeof(buffer));

    int i;
    for (i = 0; i < groups_n; i++) {
	char *g = groups[i];
	memset(g, 0, strlen(g));
	_pam_drop(g);
    }
    if (groups != NULL) {
	memset(groups, 0, groups_n * sizeof(char *));
	_pam_drop(groups);
    }

    if (cap_string != NULL || fallback == NULL) {
	return cap_string;
    }

    D(("user [%s] received fallback caps [%s]", user, fallback));
    return strdup(fallback);
}

/* data block for deferred use in iab_apply */
struct hand_off_s {
    cap_iab_t iab;
    int debug;
};

/*
 * This is the "defer" cleanup function that actually applies the IAB
 * tuple. This happens really late in the PAM session, hopefully after
 * the application has performed its setuid() function.
 */
static void iab_apply(pam_handle_t *pamh, void *data, int error_status)
{
    struct hand_off_s *h;
    cap_iab_t iab;

    h = data;
    iab = h->iab;

    int retval = error_status & ~(PAM_DATA_REPLACE|PAM_DATA_SILENT);

#ifdef PAM_DEBUG
    {
	cap_t c = cap_get_proc();
	cap_iab_t tu = cap_iab_get_proc();
	char *tc, *ttu;
	tc = cap_to_text(c, NULL);
	ttu = cap_iab_to_text(tu);

	D(("iab_apply with uid=%d,euid=%d and error_status=0x%08x \"%s\", [%s]",
	   getuid(), geteuid(), error_status, tc, ttu));

	cap_free(ttu);
	cap_free(tc);
	cap_free(tu);
	cap_free(c);
    }
#endif

    data = NULL;
    if (error_status & PAM_DATA_REPLACE) {
	goto done;
    }

    if (retval != PAM_SUCCESS || !(error_status & PAM_DATA_SILENT)) {
	goto done;
    }

    if (cap_iab_set_proc(iab) != 0) {
	D(("IAB setting failed: %s", strerror(errno)));
	if (h->debug) {
	    _pam_log(LOG_ERR, "unable to apply deferred capabilities: %s",
		     strerror(errno));
	}
    }

done:
    free(h);
    cap_free(iab);
}

/*
 * Set capabilities for current process to match the current
 * permitted+executable sets combined with the configured inheritable
 * set.
 */
static int set_capabilities(struct pam_cap_s *cs)
{
    cap_t cap_s;
    char *conf_caps;
    int ok = 0;
    cap_iab_t iab;

    cap_s = cap_get_proc();
    if (cap_s == NULL) {
	D(("your kernel is capability challenged - upgrade: %s",
	   strerror(errno)));
	return 0;
    }

    conf_caps =	read_capabilities_for_user(cs->user,
					   cs->conf_filename
					   ? cs->conf_filename:USER_CAP_FILE,
					   cs->unknown_user_ok,
					   cs->fallback, cs->debug);
    if (conf_caps == NULL) {
	D(("no capabilities found for user [%s]", cs->user));
	goto cleanup_cap_s;
    }

    ssize_t conf_caps_length = strlen(conf_caps);
    if (!strcmp(conf_caps, "all")) {
	/*
	 * all here is interpreted as no change/pass through, which is
	 * likely to be the same as none for sensible system defaults.
	 */
	ok = 1;
	goto cleanup_conf;
    }

    if (!strcmp(conf_caps, "none")) {
	/* clearing CAP_INHERITABLE will also clear the ambient caps,
	 * but for legacy reasons we do not alter the bounding set. */
	cap_clear_flag(cap_s, CAP_INHERITABLE);
	if (!cap_set_proc(cap_s)) {
	    ok = 1;
	} else {
	    if (cs->debug) {
		_pam_log(LOG_ERR, "unable to clear inheritable caps for %s: %s",
			 cs->user, strerror(errno));
	    }
	    ok = -1;
	}
	D(("cap_clear_flag() -> ok=%d", ok));
	goto cleanup_conf;
    }

    iab = cap_iab_from_text(conf_caps);
    if (iab == NULL) {
	D(("unable to parse the IAB [%s] value", conf_caps));
	if (cs->debug) {
	    _pam_log(LOG_ERR, "unable to parse IAB [%s] value", conf_caps);
	}
	goto cleanup_conf;
    }

    if (cs->defer) {
	D(("configured to delay applying IAB"));
	struct hand_off_s *h = calloc(1, sizeof(struct hand_off_s));
	if (h != NULL) {
	    h->iab = iab;
	    h->debug = cs->debug;
	    int ret = pam_set_data(cs->pamh, "pam_cap_iab", h, iab_apply);
	    if (ret != PAM_SUCCESS) {
		free(h);
		D(("unable to cache capabilities for delayed setting: %d",
		   ret));
		if (cs->debug) {
		    _pam_log(LOG_ERR, "unable to defer capabilities for %s: %d",
			     cs->user, ret);
		}
		/* since ok=0, the module will return PAM_IGNORE */
		cap_free(iab);
	    }
	} else {
	    D(("no memory for hand-off and deferred IAB application"));
	    if (cs->debug) {
		_pam_log(LOG_ERR, "unable to defer capabilities for %s: %s",
			 cs->user, strerror(errno));
	    }
	}
	iab = NULL;
    } else if (!cap_iab_set_proc(iab)) {
	D(("able to set the IAB [%s] value", conf_caps));
	ok = 1;
    } else {
	D(("unable to set the IAB [%s] value", conf_caps));
	if (cs->debug) {
	    _pam_log(LOG_ERR, "unable to apply capabilities for %s: %s",
		     cs->user, strerror(errno));
	}
	ok = -1;
    }
    cap_free(iab);

    if (cs->keepcaps) {
	/*
	 * Best effort to set keep caps - this may help work around
	 * situations where applications are using a capabilities
	 * unaware setuid() call.
	 *
	 * It isn't needed unless you want to support Ambient vector
	 * values in the IAB. In this case, it will likely also
	 * require you use the "defer" module argument.
	 */
	D(("setting keepcaps"));
	(void) cap_prctlw(PR_SET_KEEPCAPS, 1, 0, 0, 0, 0);
    }

cleanup_conf:
    memset(conf_caps, 0, conf_caps_length);
    _pam_drop(conf_caps);

cleanup_cap_s:
    cap_free(cap_s);
    cap_s = NULL;

    return ok;
}

static void parse_args(int argc, const char **argv, struct pam_cap_s *pcs)
{
    D(("parsing %d module arg(s)", argc));

    memset(pcs, 0, sizeof(*pcs));

    /* step through arguments */
    for (; argc-- > 0; ++argv) {
	if (!strcmp(*argv, "debug")) {
	    pcs->debug = 1;
	} else if (!strncmp(*argv, "config=", 7)) {
	    pcs->conf_filename = 7 + *argv;
	} else if (!strcmp(*argv, "keepcaps")) {
	    pcs->keepcaps = 1;
	} else if (!strcmp(*argv, "autoauth")) {
	    pcs->autoauth = 1;
	} else if (!strncmp(*argv, "default=", 8)) {
	    pcs->fallback = 8 + *argv;
	} else if (!strcmp(*argv, "defer")) {
	    pcs->defer = 1;
	} else if (!strcmp(*argv, "nonuser")) {
	    pcs->unknown_user_ok = 1;
	} else {
	    _pam_log(LOG_ERR, "unknown option; %s", *argv);
	}
    }
}

/*
 * pam_sm_authenticate parses the config file with respect to the user
 * being authenticated and determines if they are covered by any
 * capability inheritance rules.
 */
int pam_sm_authenticate(pam_handle_t *pamh, int flags,
			int argc, const char **argv)
{
    int retval, autoauth;
    struct pam_cap_s pcs;
    char *conf_caps;

    parse_args(argc, argv, &pcs);
    autoauth = pcs.autoauth;

    retval = pam_get_user(pamh, &pcs.user, NULL);
    if (retval == PAM_CONV_AGAIN) {
	D(("user conversation is not available yet"));
	memset(&pcs, 0, sizeof(pcs));
	return PAM_INCOMPLETE;
    }

    if (retval != PAM_SUCCESS) {
	D(("pam_get_user failed: pam error=%d", retval));
	memset(&pcs, 0, sizeof(pcs));
	return PAM_AUTH_ERR;
    }

    if (autoauth && !pcs.unknown_user_ok && getpwnam(pcs.user) == NULL) {
	D(("autoauth does not cover unknown user [%s]", pcs.user));
	autoauth = 0;
    }

    conf_caps =	read_capabilities_for_user(pcs.user,
					   pcs.conf_filename
					   ? pcs.conf_filename:USER_CAP_FILE,
					   pcs.unknown_user_ok,
					   pcs.fallback, pcs.debug);
    memset(&pcs, 0, sizeof(pcs));

    if (conf_caps) {
	D(("it appears that there are capabilities for this user [%s]",
	   conf_caps));

	/* We could also store this as a pam_[gs]et_data item for use
	   by the setcred call to follow. However, this precludes
	   using pam_cap as just a cred module, and requires that the
	   'auth' component be called first.  As it is, there is a
	   small race associated with a redundant read of the
	   config. */

	memset(conf_caps, 0, strlen(conf_caps));
	_pam_drop(conf_caps);

	return PAM_SUCCESS;
    }

    D(("there are no capabilities assigned for this user"));
    if (autoauth) {
	D(("no capabilities, but config arg requests autoauth"));
	return PAM_SUCCESS;
    }
    return PAM_IGNORE;
}

/*
 * pam_sm_setcred optionally applies inheritable capabilities loaded
 * by the pam_sm_authenticate pass for the user. If it doesn't apply
 * them directly (because of the "defer" module argument), it caches
 * the cap_iab_t value for later use during the pam_end() call.
 */
int pam_sm_setcred(pam_handle_t *pamh, int flags,
		   int argc, const char **argv)
{
    int retval = 0;
    struct pam_cap_s pcs;

    if (!(flags & (PAM_ESTABLISH_CRED | PAM_REINITIALIZE_CRED))) {
	D(("we don't handle much in the way of credentials"));
	return PAM_IGNORE;
    }

    parse_args(argc, argv, &pcs);

    retval = pam_get_item(pamh, PAM_USER, (const void **)&pcs.user);
    if ((retval != PAM_SUCCESS) || (pcs.user == NULL) || !(pcs.user[0])) {
	D(("user's name is not set"));
	return PAM_AUTH_ERR;
    }

    pcs.pamh = pamh;
    retval = set_capabilities(&pcs);
    memset(&pcs, 0, sizeof(pcs));
    if (retval < 0) {
	return PAM_SYSTEM_ERR;
    }
    return (retval ? PAM_SUCCESS:PAM_IGNORE);
}
