/*
 * Confirm that psx_syscall() doesn't use malloc() etc while it has the
 * other threads of the program stopped. Any one of them may have been
 * interrupted inside malloc(), holding a lock, in which case the
 * program would hang.
 *
 * This program has its own simple allocator, which notices such calls.
 * There are more threads here than the psx code initially has room to
 * track (256), so psx_syscall() has to grow its map of threads.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/psx_syscall.h>
#include <sys/syscall.h>
#include <unistd.h>

#define THREADS 300

static union {
    long double align;
    char space[4 << 20];
} heap;
static size_t used;
static volatile int in_psx;

static void check(void)
{
    static const char msg[] = "malloc() etc called by psx_syscall()\n";
    if (in_psx) {
	syscall(SYS_write, STDERR_FILENO, msg, sizeof(msg) - 1);
	_exit(1);
    }
}

void *malloc(size_t size)
{
    size_t at;
    check();
    if (size > sizeof(heap) / 2) {
	return NULL;
    }
    /* keep the size of each block in front of it, for realloc() */
    size = (size + 31) & ~(size_t) 15;
    at = __atomic_fetch_add(&used, size, __ATOMIC_SEQ_CST);
    if (at + size > sizeof(heap)) {
	return NULL;
    }
    memcpy(heap.space + at, &size, sizeof(size));
    return heap.space + at + 16;
}

void *calloc(size_t n, size_t size)
{
    /* never reused, so still zero */
    return (size && n > sizeof(heap) / size) ? NULL : malloc(n * size);
}

void *realloc(void *old, size_t size)
{
    void *ptr = malloc(size);
    if (ptr != NULL && old != NULL) {
	size_t had;
	memcpy(&had, (char *) old - 16, sizeof(had));
	had -= 16;
	memcpy(ptr, old, had < size ? had : size);
    }
    return ptr;
}

void free(void *ptr)
{
    if (ptr != NULL) {
	check();
    }
}

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

static void *waiter(void *arg)
{
    pthread_mutex_lock(&mu);
    pthread_mutex_unlock(&mu);
    return arg;
}

int main(void)
{
    static pthread_t tid[THREADS];
    pthread_attr_t attr;
    long ret;
    int i;

    alarm(20);
    /* the first use allocates things, with nothing stopped yet */
    psx_syscall(SYS_getpid, 0);

    pthread_mutex_lock(&mu);
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 128 << 10);
    for (i = 0; i < THREADS; i++) {
	if (pthread_create(&tid[i], &attr, waiter, NULL) != 0) {
	    perror("pthread_create");
	    return 1;
	}
    }
    in_psx = 1;
    ret = psx_syscall(SYS_getpid, 0);
    in_psx = 0;
    pthread_mutex_unlock(&mu);
    for (i = 0; i < THREADS; i++) {
	pthread_join(tid[i], NULL);
    }
    if (ret != getpid()) {
	fprintf(stderr, "psx_syscall failed\n");
	return 1;
    }
    printf("psx_map_test PASSED\n");
    return 0;
}
