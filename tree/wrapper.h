#ifndef _WRAPPER_H
#define _WRAPPER_H

#include "merkletree.h"

#define FAILURE_FILE_READ 4
#define FAILURE_MEMORY 3
#define FAILURE_PROOF_COMPUTE 2
#define FAILURE_TREE_READ 1
#define SUCCESS 0

#define TREE_ROOT_SIZE VALUE_SIZE

int process_epoch(int epoch_id, int min_epoch_id, char *previousFilename, char *currentFilename, unsigned char* treeRoot, char *err_msg, size_t err_msg_size);

#endif