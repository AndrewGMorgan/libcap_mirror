#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/psx_syscall.h>

#define THREADS 8
#define LOOPS 2000

static void *worker(void *arg)
{
    (void) arg;
    for (int i = 0; i < LOOPS; i++) {
	if (psx_syscall(SYS_getpid, 0) <= 0) {
	    fprintf(stderr, "psx_syscall failed\n");
	    exit(1);
	}
    }
    return NULL;
}

int main(void)
{
    pthread_t tid[THREADS];

    alarm(20);
    for (long i = 0; i < THREADS; i++) {
	if (pthread_create(&tid[i], NULL, worker, (void *) i) != 0) {
	    perror("pthread_create");
	    return 1;
	}
    }
    for (int i = 0; i < THREADS; i++) {
	pthread_join(tid[i], NULL);
    }
    printf("psx_concurrent_test PASSED\n");
    return 0;
}
