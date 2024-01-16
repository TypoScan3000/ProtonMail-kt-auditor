#include "buffer.h"

#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <unistd.h>

void buffer_free(Buffer *buffer) {
    if (buffer->data != NULL) {
        munmap(buffer->data, buffer->len);

        shm_unlink(buffer->data_name);
        close(buffer->data_fd);
        buffer->data = NULL;
    }

    if (buffer->num != NULL) {
        munmap(buffer->num, sizeof(unsigned long));
        shm_unlink(buffer->num_name);
        close(buffer->num_fd);

        buffer->num = NULL;
    }
}

void buffers_free_all(Buffer *buffers) {
    for (int i = 0; buffers[i].data_fd > 0 && i < MAX_CONCURRENCY; i++) {
        buffer_free(buffers + i);
    }
}

int buffer_alloc(Buffer *buffer, unsigned long len, int ctr, int type) {
    buffer->len = sizeof(MerkleNode) * len;

    sprintf(buffer->data_name, "MerkleNodes-%d-%d", ctr, type);
    sprintf(buffer->num_name, "MerkleNum-%d-%d", ctr, type);

    buffer->num_fd = shm_open(buffer->num_name, O_CREAT | O_TRUNC | O_RDWR, 0666);
    if (buffer->num_fd == -1) {
        return EXIT_FAILURE;
    }

    if (ftruncate(buffer->num_fd, sizeof(unsigned long)) != 0) {
        return EXIT_FAILURE;
    }

    buffer->num = mmap(0, sizeof(unsigned long), PROT_READ | PROT_WRITE, MAP_SHARED, buffer->num_fd, 0);
    if (buffer->num == MAP_FAILED) {
        return EXIT_FAILURE;
    }
    *buffer->num = len;

    buffer->data_fd = shm_open(buffer->data_name, O_CREAT | O_TRUNC | O_RDWR, 0666);
    if (buffer->data_fd == -1) {
        return EXIT_FAILURE;
    }

    if (ftruncate(buffer->data_fd, buffer->len) != 0) {
        return EXIT_FAILURE;
    }

    buffer->data = mmap(0, buffer->len, PROT_READ | PROT_WRITE, MAP_SHARED, buffer->data_fd, 0);

    if (buffer->data == MAP_FAILED) {
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}