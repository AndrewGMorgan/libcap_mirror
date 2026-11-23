/*
 * Confirm that cap_launcher_set_chroot() keeps the previously configured
 * root when copying a replacement path fails, and that a NULL root still
 * clears the setting.
 *
 * An allocation failure is provoked by lowering the RLIMIT_AS soft limit
 * just above current usage before setting a 64 MiB replacement path. No
 * privilege is required. The test skips itself if the failure cannot be
 * provoked.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/capability.h>
#include <sys/resource.h>
#include <sys/wait.h>

#define BIG_PATH_LEN (64u << 20)

/* Returns 1 if the launched program ran and exited with status 0. */
static int launch_runs(cap_launch_t launcher)
{
    int status;
    pid_t pid = cap_launch(launcher, NULL);

    if (pid <= 0) {
       return 0;
    }
    if (waitpid(pid, &status, 0) != pid) {
       return 0;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* Current virtual memory size in bytes, or 0 if unknown. */
static size_t vm_size(void)
{
    unsigned long pages = 0;
    FILE *f = fopen("/proc/self/statm", "r");

    if (f == NULL) {
       return 0;
    }
    if (fscanf(f, "%lu", &pages) != 1) {
       pages = 0;
    }
    fclose(f);
    return (size_t) pages * (size_t) sysconf(_SC_PAGESIZE);
}

int main(void)
{
    const char *args[] = { "/bin/true", NULL };
    const char *envp[] = { NULL };
    struct rlimit saved, lowered;
    cap_launch_t launcher;
    char *big;
    size_t used;
    int ret, err, result = 1;

    launcher = cap_new_launcher(args[0], args, envp);
    if (launcher == NULL) {
       perror("cap_new_launcher");
       return 1;
    }
    big = malloc(BIG_PATH_LEN + 1);
    if (big == NULL) {
       perror("malloc");
       goto out_launcher;
    }
    memset(big, 'a', BIG_PATH_LEN);
    big[0] = '/';
    big[BIG_PATH_LEN] = '\0';

    if (cap_launcher_set_chroot(launcher, "/nonexistent-libcap-root") != 0) {
       perror("cap_launcher_set_chroot");
       goto out_big;
    }
    if (launch_runs(launcher)) {
       fprintf(stderr, "launch ignored the configured chroot\n");
       goto out_big;
    }

    used = vm_size();
    if (used == 0 || getrlimit(RLIMIT_AS, &saved) != 0) {
       printf("chroot_setter_test: skipped (cannot read memory usage)\n");
       result = 0;
       goto out_big;
    }
    lowered = saved;
    lowered.rlim_cur = used + BIG_PATH_LEN / 2;
    if (saved.rlim_max != RLIM_INFINITY && lowered.rlim_cur > saved.rlim_max) {
       printf("chroot_setter_test: skipped (RLIMIT_AS too low)\n");
       result = 0;
       goto out_big;
    }
    if (setrlimit(RLIMIT_AS, &lowered) != 0) {
       printf("chroot_setter_test: skipped (cannot lower RLIMIT_AS)\n");
       result = 0;
       goto out_big;
    }
    errno = 0;
    ret = cap_launcher_set_chroot(launcher, big);
    err = errno;
    if (setrlimit(RLIMIT_AS, &saved) != 0) {
       perror("restoring RLIMIT_AS");
       goto out_big;
    }

    if (ret == 0) {
       if (launch_runs(launcher)) {
           fprintf(stderr, "failed copy cleared the configured chroot\n");
       } else {
           printf("chroot_setter_test: skipped (allocation did not fail)\n");
           result = 0;
       }
       goto out_big;
    }
    if (err != ENOMEM) {
       fprintf(stderr, "expected ENOMEM, got %s\n", strerror(err));
       goto out_big;
    }
    if (launch_runs(launcher)) {
       fprintf(stderr, "launched outside the configured chroot\n");
       goto out_big;
    }

    /* NULL must still clear the setting. */
    if (cap_launcher_set_chroot(launcher, NULL) != 0) {
       perror("clearing chroot");
       goto out_big;
    }
    if (!launch_runs(launcher)) {
       fprintf(stderr, "launch failed after clearing the chroot\n");
       goto out_big;
    }

    printf("chroot_setter_test: PASSED\n");
    result = 0;

out_big:
    free(big);
out_launcher:
    if (cap_free(launcher) != 0) {
       perror("cap_free");
       result = 1;
    }
    return result;
}
