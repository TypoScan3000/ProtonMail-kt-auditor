#pragma once

#include "merklenode.h"

#define MAX_CONCURRENCY 128
#define MEM_NAME_LEN 20

typedef struct {
    MerkleNode *data;
    unsigned long len;
    int data_fd;
    char data_name[MEM_NAME_LEN];

    unsigned long *num;  // Number of stored nodes
    int num_fd;
    char num_name[MEM_NAME_LEN];
} Buffer;

void buffer_free(Buffer *buffer);
void buffers_free_all(Buffer *buffers);
int buffer_alloc(Buffer *buffer, unsigned long len, int ctr, int type);