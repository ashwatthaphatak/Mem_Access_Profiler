#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void shuffle(size_t *indices, size_t count)
{
    for (size_t i = count; i > 1; --i) {
        size_t j = (size_t) (rand() % i);
        size_t k = i - 1;
        size_t tmp = indices[k];
        indices[k] = indices[j];
        indices[j] = tmp;
    }
}

static void touch_random(uint8_t *buf, const size_t *indices,
    size_t count, size_t page_sz)
{
    for (size_t i = 0; i < count; ++i) {
        uint8_t *page = buf + indices[i] * page_sz;
        page[0] ^= (uint8_t)(i & 0xFF);
    }
}

int main(int argc, char **argv)
{
    size_t pages = 4096; // ~16 MiB with 4 KiB pages
    if (argc > 1) {
        char *end = NULL;
        unsigned long long val = strtoull(argv[1], &end, 10);
        if (end && *end == '\0' && val > 0) {
            pages = (size_t)val;
        } else {
            fprintf(stderr, "Invalid page count '%s'\n", argv[1]);
            return 1;
        }
    }

    long sys_page_sz = sysconf(_SC_PAGESIZE);
    if (sys_page_sz <= 0) {
        perror("sysconf");
        return 1;
    }
    size_t page_sz = (size_t)sys_page_sz;
    size_t total_bytes = pages * page_sz;

    uint8_t *buffer = NULL;
    int rc = posix_memalign((void **)&buffer, page_sz, total_bytes);
    if (rc != 0) {
        fprintf(stderr, "posix_memalign failed: %s\n", strerror(rc));
        return 1;
    }
    memset(buffer, 0, total_bytes);

    size_t *order = malloc(pages * sizeof(size_t));
    if (!order) {
        fprintf(stderr, "Failed to allocate shuffle table\n");
        free(buffer);
        return 1;
    }
    for (size_t i = 0; i < pages; ++i)
        order[i] = i;

    srand((unsigned int)time(NULL));
    shuffle(order, pages);

    printf("Random page toucher: pages=%zu (~%.2f MiB)\n",
        pages, (double)total_bytes / (1024.0 * 1024.0));

    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);
    touch_random(buffer, order, pages, page_sz);
    clock_gettime(CLOCK_MONOTONIC, &end);
    double elapsed =
        (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1e9;
    printf("First random pass took %.6f s\n", elapsed);

    shuffle(order, pages);
    clock_gettime(CLOCK_MONOTONIC, &start);
    touch_random(buffer, order, pages, page_sz);
    clock_gettime(CLOCK_MONOTONIC, &end);
    elapsed = (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1e9;
    printf("Second random pass took %.6f s\n", elapsed);

    printf("Sleeping for 3 seconds so memprofd can capture steady activity...\n");
    sleep(3);

    free(order);
    free(buffer);
    return 0;
}
