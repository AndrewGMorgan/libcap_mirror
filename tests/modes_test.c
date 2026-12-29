#include <stdio.h>
#include <stdlib.h>
#include <sys/capability.h>

int main(int argc, char **argv)
{
    unsigned bits = cap_get_secbits();
    if (~bits == 0) {
	printf("secbits call failed\n");
	exit(1);
    }
    printf("secbits = 0%o\n", bits);

    cap_mode_t mode = cap_get_mode();
    printf("mode = %d (%s)\n", mode, cap_mode_name(mode));
    exit(0);
}
