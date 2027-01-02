#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/capability.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * An exec failure in the cap_launch child must be reported to the parent
 * with the exec errno, not replaced by ECHILD.
 */

int main(void) {
    const char * const args[] = { "/nonexistent/cap-launch-errno-test", NULL };
    cap_launch_t attr;
    pid_t child;

    attr = cap_new_launcher(args[0], args, NULL);
    if (attr == NULL) {
	perror("cap_new_launcher");
	return 1;
    }

    errno = 0;
    child = cap_launch(attr, NULL);
    if (child != -1) {
	fprintf(stderr, "cap_launch returned %d, expected -1\n", (int) child);
	if (child > 0) {
	    waitpid(child, NULL, 0);
	}
	return 1;
    }
    if (errno != ENOENT) {
	fprintf(stderr, "cap_launch errno %d (%s), expected ENOENT (%d)\n",
		errno, strerror(errno), ENOENT);
	return 1;
    }
    if (cap_free(attr) != 0) {
	perror("cap_free");
	return 1;
    }

    printf("cap_launch reported ENOENT from the failed child exec\n");
    return 0;
}
