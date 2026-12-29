#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/psx_syscall.h>
#include <unistd.h>

static void send_psx_signal(void) {
    kill(getpid(), 33);
}

int main(void) {
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    if (syscall(SYS_rt_sigaction, 33, &sa, NULL, 8) != 0) {
       perror("rt_sigaction");
       return 1;
    }

    if (atexit(send_psx_signal) != 0) {
       perror("atexit");
       return 1;
    }

    if (psx_syscall(SYS_getpid, 0) <= 0) {
       perror("psx_syscall");
       return 1;
    }

    printf("%s PASSED\n", "psx_cleanup_test");
    return 0;
}
