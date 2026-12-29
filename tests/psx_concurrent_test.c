#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/psx_syscall.h>

int threads = 8;
int loops = 2000;
int timeout = 20;

static void *antagonist(void *index)
{
    int i;
    fprintf(stderr, "NOTICE: running seteuid() antagonist thread\n");
    for (i = 0; i < loops; i++) {
	uid_t euid = 1-(i&1);
	if (seteuid(euid) != 0) {
	    fprintf(stderr, "seteuid(%d) [%d for %ld] failed: %s\n",
		    euid, i, (long) index, strerror(errno));
	    exit(1);
	}
    }
    return NULL;
}

static void *worker(void *index)
{
    int i;
    for (i = 0; i < loops; i++) {
	if (psx_syscall(SYS_geteuid, 0) < 0) {
	    fprintf(stderr, "psx_syscall [%d for %ld] failed: %s\n",
		    i, (long) index, strerror(errno));
	    exit(1);
	}
    }
    return NULL;
}

/* For debugging purposes, you can set a breakpoint here. */
static void handle_alarm(int sig) {
    fprintf(stderr, "test timed out = FAILURE\n");
    _exit(1);
}

int main(int argc, char **argv)
{
    pthread_t *tid;
    long i;
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_alarm;
    sigaction(SIGALRM, &sa, NULL);

    for (i=1; i<argc; i++) {
	if (strncmp(argv[i], "--loops=", 8) == 0) {
	    loops = atoi(argv[i]+8);
	} else if (strncmp(argv[i], "--threads=", 10) == 0) {
	    threads = atoi(argv[i]+10);
	} else if (strncmp(argv[i], "--timeout=", 10) == 0) {
	    timeout = atoi(argv[i]+10);
	} else {
	    fprintf(stderr, "unknown argument: '%s'\n", argv[i]);
	    exit(1);
	}
    }

    tid = calloc(threads, sizeof(tid));
    if (tid == NULL) {
	fprintf(stderr, "failed to create tid[%d]: %s\n",
		threads, strerror(errno));
	exit(1);
    }

    alarm(timeout);

    for (i = 0; i < threads; i++) {
	if (i == 0 && getuid() == 0) {
	    if (pthread_create(&tid[i], NULL, antagonist, (void *) i) != 0) {
		fprintf(stderr, "pthread_create for %ld failed: %s\n",
			i, strerror(errno));
		return 1;
	    }
	    continue;
	}
	if (pthread_create(&tid[i], NULL, worker, (void *) i) != 0) {
	    fprintf(stderr, "pthread_create for %ld failed: %s\n",
		    i, strerror(errno));
	    return 1;
	}
    }
    for (i = 0; i < threads; i++) {
	pthread_join(tid[i], NULL);
    }
    printf("psx_concurrent_test PASSED\n");
    return 0;
}
