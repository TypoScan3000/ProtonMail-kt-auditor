#include "merklenode.h"

#include <string.h>

bool node_is_next_sibling(MerkleNode *node, int level) {
    size_t bytes;

    // Compare on the parent level
    level--;

    // Unfortunately we can't do bitwise comparisons, so we fist compare the first bytes as a whole, then for the last
    // byte we resort to bitwise shifting. Ignore all smaller bits by shifting them over the 2^0.
    // Example: check level 99:
    // - Compare first 12 bytes with memcmp
    // - Compare only the first 3 bits of the last byte by shifting by (8 - 3) = 5 bits to the right
    bytes = (size_t)(level / 8);
    if ((bytes == 0                                             // no bytes to compare
         || memcmp(node->label, (node + 1)->label, bytes) == 0  // Compare the first n bytes
         ) &&
        ((level % 8) == 0  // If full byte we're done
         || ((node->label[bytes]) >> (8 - (level % 8))) == (((node + 1)->label[bytes]) >> (8 - (level % 8)))
         // If we have a partial byte shift by (8 - n) bits to the right to compare the first n bits.
         )) {
        return true;
    }

    return false;
}