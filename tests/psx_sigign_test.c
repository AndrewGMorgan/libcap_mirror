#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/psx_syscall.h>

struct ksa {
    void *handler;
    unsigned long flags;
    void *restorer;
    unsigned long mask;
};

int main(void) {
    struct ksa sa;

    memset(&sa, 0, sizeof(sa));
    sa.handler = (void *) 1; /* SIG_IGN */
    if (syscall(SYS_rt_sigaction, 33, &sa, NULL, 8) != 0) {
	perror("rt_sigaction");
	return 1;
    }

    psx_syscall(SYS_getpid, 0);
    kill(getpid(), 33);
    printf("%s PASSED\n", "psx_sigign_test");
    return 0;
}
