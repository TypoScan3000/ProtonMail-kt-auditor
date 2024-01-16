#pragma once

#include <stdbool.h>

// Leaves are not hash values, but a combination of a hashed signed key list (the raw value) and a revision number. The
// storage format consists simply of the concatenation of all the (concatenated) label, raw value, and revision triples.
#define RAW_VALUE_SIZE 32
// NOTE(jsadun): This code assumes that CHAR_BITS is 8
#define VALUE_SIZE 32
#define LABEL_SIZE 32
#define REVISION_SIZE 4
#define VRF_SIZE 28

// An internal node of the depth-LABEL_SIZE*8 Merkle tree. To fully
//   understand the node, it is necessary to know what level/depth of the
//   tree it is at, but that is stored implicitly.
typedef struct node {
    // Labels are bitstrings describing the position of a leaf in the binary tree,
    //   stored as the path from root to leaf in LSB-first order in each byte. Internal
    //   nodes store the label of some arbitrary leaf that they are an ancestor of.
    unsigned char label[LABEL_SIZE];
    // The root hash of the Merkle subtree rooted at this node.
    unsigned char value[VALUE_SIZE];
} MerkleNode;

// Given an array of two adjactent-in-memory nodes at the given level, return whether
//   they are siblings, the two children of a single shared parent in the conceptual tree.
bool node_is_next_sibling(MerkleNode *node, int level);
