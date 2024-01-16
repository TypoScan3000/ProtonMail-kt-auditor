#include "encoding.h"
#include <string.h>
#include "wrapper.h"
#include <stdio.h>

int process_epoch(
    int epoch_id, 
    int min_epoch_id, 
    char *previousFilename, 
    char *currentFilename, 
    unsigned char* treeRoot,
    char *err_msg,
    size_t err_msg_size
) {
    EpochInfo info = {(uint32_t) epoch_id, (uint32_t) min_epoch_id};
    // Load the trees into memory
    MerkleTree *mt = new_tree();
    if (mt == NULL) {
        return FAILURE_TREE_READ;
    }

    int code = tree_read(mt, currentFilename, previousFilename, info, true, err_msg, err_msg_size);
    switch(code) {
    case SUCCESS_TREE_READ:
        break;
    case ERROR_TREE_READ_FILE:
        return FAILURE_FILE_READ;
    case ERROR_TREE_READ_MEMORY:
        return FAILURE_MEMORY;
    default:
        return FAILURE_TREE_READ;
    }

    // Compute proof
    code = tree_compute_proof(mt, err_msg, err_msg_size);
    if (code != EXIT_SUCCESS) {
        tree_free(mt);
        if (code == EXIT_MEMORY) {
            return FAILURE_MEMORY;
        }
        return FAILURE_PROOF_COMPUTE;
    }
    memcpy(treeRoot, tree_get_root(mt), VALUE_SIZE);
    tree_free(mt);
    return SUCCESS;
}
