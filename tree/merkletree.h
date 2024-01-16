#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#include "merklenode.h"

#define ERROR_TREE_READ_INVALID 3
#define ERROR_TREE_READ_FILE 2
#define ERROR_TREE_READ_MEMORY 1
#define SUCCESS_TREE_READ 0

#define EXIT_MEMORY 10

// A partially-computed Merkle tree.
typedef struct tree {
    // The non-empty nodes of the tree, stored separated by level as in breadth-first search. Since
    //   empty nodes are skipped, the other nodes store their labels (paths from root), and must be
    //   in sorted order.
    // Levels are indexed from root (0) to leaf (LABEL_SIZE * 8).
    // Levels are allocated as needed and deallocated eagerly, so they may be NULL.
    MerkleNode *levels[LABEL_SIZE * 8 + 1];
    // The number of non-empty nodes in each layer.
    unsigned long length[LABEL_SIZE * 8 + 1];
    // The number of non-empty nodes in the just-processed or current layer, used to allocate memory
    //   for future layers. Since each layer has at most as many non-empty nodes as non-empty children,
    //   this number is nondecreasing.
    unsigned long alloc_len;
} MerkleTree;

typedef struct epoch_info {
    // Current epoch ID
    uint32_t epoch_id;
    // Minimum epoch ID that can be dropped from the tree
    uint32_t min_epoch_id;
} EpochInfo;


// Read in the leaves of a tree from curr_filename into a new tree, filling out the leaf level only. If
//   check_file is set, then we check the files for inconsistencies according to EpochInfo.
//   curr_filename must be non-null.
int tree_read(MerkleTree *tree, const char *curr_filename, const char *prev_filename, EpochInfo info, bool check_file, char *err_msg, size_t size_err_msg);
// Clean up the memory associated with a tree. Like free, tree_free(NULL) is safe and will do nothing.
void tree_free(MerkleTree *tree);
// Fill in all the levels of the tree by building them up from the leaves. Denotes success via a process return code (e.g. EXIT_SUCCESS on
// success). Does not take ownership of the tree.
int tree_compute_proof(MerkleTree *tree, char *err_msg, size_t size_err_msg);
// Return the hash value of the root of the tree. Returns NULL if tree_compute_proof has not been run successfully.
unsigned char *tree_get_root(MerkleTree *tree);
// Create a fully empty tree, or NULL on failure. Leaves alloc_len uninitialized.
MerkleTree *new_tree();
