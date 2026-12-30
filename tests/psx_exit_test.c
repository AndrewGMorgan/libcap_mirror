/*
 * Confirm that a program can exit() while its other threads are busy:
 *
 * - a child fork()ed by another thread at any time during the exit can
 *   use psx_syscall().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/psx_syscall.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define FORK_RUNS 100
#define FORKERS 3

static volatile int forked;

static void *forker(void *arg)
{
    for (;;) {
	pid_t pid = fork();
	if (pid == 0) {
	    alarm(10);
	    _exit(psx_syscall(SYS_getpid, 0) == getpid() ? 0 : 1);
	}
	forked = 1;
	usleep(50);
    }
    return arg;
}

static void start(void *(*fn)(void *), int count)
{
    pthread_t tid;
    while (count-- > 0) {
	if (pthread_create(&tid, NULL, fn, NULL) != 0) {
	    perror("pthread_create");
	    _exit(1);
	}
    }
}

static void exit_with_forks(int run)
{
    psx_syscall(SYS_getpid, 0);
    start(forker, FORKERS);
    while (!forked) {
	usleep(10);
    }
    usleep(run * 7);
    exit(0);
}

/* run fn in processes of its own, and wait for all of their children too */
static void try(const char *what, void (*fn)(int), int runs)
{
    int i, status;
    for (i = 0; i < runs; i++) {
	pid_t pid = fork();
	if (pid < 0) {
	    perror("fork");
	    exit(1);
	}
	if (pid == 0) {
	    fn(i);
	}
	while (wait(&status) > 0) {
	    if (WIFSIGNALED(status)) {
		fprintf(stderr, "%s: killed by signal %d (%s) in run %d\n", what,
			WTERMSIG(status), strsignal(WTERMSIG(status)), i);
		exit(1);
	    }
	    if (WEXITSTATUS(status) != 0) {
		fprintf(stderr, "%s: failed in run %d\n", what, i);
		exit(1);
	    }
	}
    }
}

int main(void)
{
    /* wait() here for the children of a process that is gone, as well */
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
	perror("prctl");
	return 1;
    }
    try("child fork()ed during exit()", exit_with_forks, FORK_RUNS);
    printf("psx_exit_test PASSED\n");
    return 0;
}
