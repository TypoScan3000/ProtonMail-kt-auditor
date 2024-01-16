#include "merkletree.h"

#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#ifdef __unix__
#include <sys/sysinfo.h>
#endif
#include <sys/wait.h>
#include <unistd.h>

#include "buffer.h"
#include "sha2.h"

// How far up the tree the threads should compute before switching to a sequential implementation.
// When updating this value, make sure to change the code in tree_compute_proof, which hardcodes that the first two bytes of the label are
//   not processed by the threads.
#define THREAD_END_LEVEL 16

#define READ_LINE_SUCCESS 0
#define READ_LINE_EOF 1
#define READ_LINE_ERROR 2

void tree_free(MerkleTree *tree) {
    if (tree == NULL) {
        return;
    }

    int i;

    for (i = 0; i < LABEL_SIZE * 8; i++) {
        // Free is safe on NULL.
        free(tree->levels[i]);
    }

    free(tree);
}

// Create a fully empty tree, or NULL on failure. Leaves alloc_len uninitialized.
MerkleTree *new_tree() {
    MerkleTree *tree = malloc(sizeof(MerkleTree));
    if (tree == NULL) {
        return NULL;
    }

    for (int i = 0; i <= LABEL_SIZE * 8; i++) {
        tree->levels[i] = NULL;
        tree->length[i] = 0;
    }

    return tree;
}

bool tree_alloc_level(MerkleTree *tree, int level) {
    if (tree == NULL || tree->alloc_len == 0) {
        return false;
    }
    tree->levels[level] = malloc(sizeof(MerkleNode) * tree->alloc_len);
    if (tree->levels[level] == NULL) {
        return false;
    }
    return true;
}

unsigned long tree_append_level(MerkleTree *tree, int level, unsigned char *value, unsigned char *label) {
    memcpy((tree->levels[level] + tree->length[level])->value, value, VALUE_SIZE);
    memcpy((tree->levels[level] + tree->length[level])->label, label, LABEL_SIZE);
    tree->length[level]++;

    return tree->length[level];
}

uint32_t decodeBigEndian(unsigned char *data) {
    return (((uint32_t) *data) << 24) + (((uint32_t) * (data + 1)) << 16) + (((uint32_t) * (data + 2)) << 8) + ((uint32_t) * (data + 3));
}

// Read a single leaf into label, (raw) value, and revision.
// value must have storage space available not just for the raw value but also the revision. Returns whether
// a leaf was successfully read.
int read_leaf(FILE *in_file, unsigned char *label, uint32_t *revision, unsigned char *value, uint32_t *min_epoch_id, bool *same_address, char *err_msg, size_t size_err_msg) {
    unsigned char label_new[LABEL_SIZE], value_new[RAW_VALUE_SIZE + REVISION_SIZE];

    if (fread(label_new, LABEL_SIZE, 1, in_file) != 1) {
        return READ_LINE_EOF;
    }

    if (fread(value_new, RAW_VALUE_SIZE + REVISION_SIZE, 1, in_file) != 1) {
        return READ_LINE_EOF;
    }

    // Revisions and MinEpochIDs are stored in big-endian order
    uint32_t revision_new = decodeBigEndian(&label_new[VRF_SIZE]);
    uint32_t min_epoch_id_new = decodeBigEndian(&value_new[RAW_VALUE_SIZE]);

    if (memcmp(label_new, label, LABEL_SIZE) <= 0) {  // File is not sorted
        snprintf(err_msg, size_err_msg, "Non-sorted file");
        return READ_LINE_ERROR;
    }

    if (memcmp(label_new, label, VRF_SIZE) == 0) {  // Same address
        *same_address = true;
        if (*revision != revision_new - 1) {
            snprintf(err_msg, size_err_msg, "Wrong revision number");
            return READ_LINE_ERROR;
        }

        if (*min_epoch_id > min_epoch_id_new) {
            snprintf(err_msg, size_err_msg, "Wrong MinEpochID value");
            return READ_LINE_ERROR;
        }
    } else {  // different address
        *same_address = false;
    }

    memcpy(label, label_new, LABEL_SIZE);
    memcpy(value, value_new, RAW_VALUE_SIZE + REVISION_SIZE);
    *revision = revision_new;
    *min_epoch_id = min_epoch_id_new;

    return READ_LINE_SUCCESS;
}

int tree_read(MerkleTree *tree, const char *curr_filename, const char *prev_filename, EpochInfo info, bool check_file, char *err_msg, size_t size_err_msg) {
    unsigned long i, len;
    uint32_t min_epoch_id_prev, min_epoch_id_curr;
    uint32_t revision_prev, revision_curr;
    bool same_address_curr = false, same_address_prev = false;

    FILE *in_curr_file, *in_prev_file = NULL;
    unsigned char label_curr[LABEL_SIZE] = {0}, orig_value_curr[RAW_VALUE_SIZE + REVISION_SIZE], value[VALUE_SIZE],
                  label_prev[LABEL_SIZE] = {0}, orig_value_prev[RAW_VALUE_SIZE + REVISION_SIZE];
    // Open the files. These will be leaked in the error case, which is tolerable because the worker
    //   will presumably immediately exit.
    if (prev_filename != NULL) {
        in_prev_file = fopen(prev_filename, "rb");
        if (in_prev_file == NULL) {
            snprintf(err_msg, size_err_msg, "Unable to open previous epoch file");
            return ERROR_TREE_READ_FILE;
        }
    }

    in_curr_file = fopen(curr_filename, "rb");
    if (in_curr_file == NULL) {
        snprintf(err_msg, size_err_msg, "Unable to open current epoch file");
        return ERROR_TREE_READ_FILE;
    }

    // Predetermine the number of leaves to allocate space for them.
    fseek(in_curr_file, 0, SEEK_END);
    len = ftell(in_curr_file);
    fseek(in_curr_file, 0, SEEK_SET);
    if (len % (LABEL_SIZE + RAW_VALUE_SIZE + REVISION_SIZE) != 0) {
        snprintf(err_msg, size_err_msg, "Current epoch length is not a multiple of the leaf size");
        return ERROR_TREE_READ_INVALID;
    }
    tree->alloc_len = (unsigned long) len / (LABEL_SIZE + RAW_VALUE_SIZE + REVISION_SIZE);

    if (!tree_alloc_level(tree, LABEL_SIZE * 8)) {
        tree_free(tree);
        snprintf(err_msg, size_err_msg, "Unable to allocate memory for level %d", LABEL_SIZE * 8);
        return ERROR_TREE_READ_MEMORY;
    }

    int state_prev = READ_LINE_EOF;
    if (check_file && info.epoch_id != 1 && in_prev_file != NULL) {
        state_prev = read_leaf(in_prev_file, label_prev, &revision_prev, orig_value_prev, &min_epoch_id_prev, &same_address_prev, err_msg, size_err_msg);
    }

    int state_current = read_leaf(in_curr_file, label_curr, &revision_curr, orig_value_curr, &min_epoch_id_curr, &same_address_curr, err_msg, size_err_msg);

    for (i = 0; state_current == READ_LINE_SUCCESS; i++) {
        if (i == tree->alloc_len) {
            // This can happen if the file has grown, the calculation of alloc_len is wrong,
            // or there is trailing data less than a single leaf.
            tree_free(tree);
            snprintf(err_msg, size_err_msg, "Malformed data: too many lines at position %lu", i);
            return ERROR_TREE_READ_INVALID;
        }

        if (state_prev == READ_LINE_SUCCESS) {
            while (state_prev == READ_LINE_SUCCESS && memcmp(label_prev, label_curr, LABEL_SIZE) < 0) {  // Deleted leaves
                // Deleted leaves must belong to the same address
                if (memcmp(label_prev, label_curr, VRF_SIZE) != 0) {
                    tree_free(tree);
                    snprintf(err_msg, size_err_msg, "Deleted address at position %lu", i);
                    return ERROR_TREE_READ_INVALID;
                }

                // Deleted revision must be lower than the earliest remaining
                if (revision_curr < revision_prev) {
                    tree_free(tree);
                    snprintf(err_msg, size_err_msg, "Bad revision ordering at position %lu", i);
                    return ERROR_TREE_READ_INVALID;
                }

                // Earliest remaining leaf must start at or before MinEpochID
                if (min_epoch_id_curr > info.min_epoch_id) {
                    tree_free(tree);
                    snprintf(err_msg, size_err_msg, "Early dropped revision at position %lu", i);
                    return ERROR_TREE_READ_INVALID;
                }

                state_prev = read_leaf(in_prev_file, label_prev, &revision_prev, orig_value_prev, &min_epoch_id_prev, &same_address_prev, err_msg, size_err_msg);
            }

            if (memcmp(label_prev, label_curr, LABEL_SIZE) > 0) {  // New leaf
                // If different address from last leaf, then revision should be 1
                if (!same_address_curr && revision_curr != 1) {
                    tree_free(tree);
                    snprintf(err_msg, size_err_msg, "Wrong revision %u found for new address at position %lu", revision_curr, i);
                    return ERROR_TREE_READ_INVALID;
                }

                // New leaves need to have current epoch id
                if (min_epoch_id_curr != info.epoch_id) {
                    tree_free(tree);
                    snprintf(err_msg, size_err_msg, "Wrong min epoch id found for new address at position %lu", i);
                    return ERROR_TREE_READ_INVALID;
                }
            }

            if (memcmp(label_prev, label_curr, LABEL_SIZE) == 0) {  // Existing address
                // Existing leaf cannot change value
                if (memcmp(orig_value_prev, orig_value_curr, RAW_VALUE_SIZE) != 0) {
                    tree_free(tree);
                    snprintf(err_msg, size_err_msg, "Changed data found for address at position %lu", i);
                    return ERROR_TREE_READ_INVALID;
                }

                // Existing leaf cannot change MinEpochID
                if (min_epoch_id_curr != min_epoch_id_prev) {
                    tree_free(tree);
                    snprintf(err_msg, size_err_msg, "Changed epoch id found for address at position %lu", i);
                    return ERROR_TREE_READ_INVALID;
                }

                // Read next element from previous file, if done no more to check
                state_prev = read_leaf(in_prev_file, label_prev, &revision_prev, orig_value_prev, &min_epoch_id_prev, &same_address_prev, err_msg, size_err_msg);
            }
        } else if (check_file) {
            // If different address from last leaf, then revision should be 1
            if (!same_address_curr && revision_curr != 1) {
                tree_free(tree);
                snprintf(err_msg, size_err_msg, "Wrong revision %u found for new address at position %lu", revision_curr, i);
                return ERROR_TREE_READ_INVALID;
            }

            if (min_epoch_id_curr != info.epoch_id) {
                tree_free(tree);
                snprintf(err_msg, size_err_msg, "Wrong min epoch id found for new address at position %lu", i);
                return ERROR_TREE_READ_INVALID;
            }
        }

        // Apply sha256 to vectors
        sha256(orig_value_curr, RAW_VALUE_SIZE + REVISION_SIZE, value);

        tree_append_level(tree, LABEL_SIZE * 8, value, label_curr);

        state_current = read_leaf(in_curr_file, label_curr, &revision_curr, orig_value_curr, &min_epoch_id_curr, &same_address_curr, err_msg, size_err_msg);
    }

    if (state_current == READ_LINE_ERROR) {
        tree_free(tree);
        return ERROR_TREE_READ_INVALID;
    }

    if (state_prev == READ_LINE_ERROR) {
        tree_free(tree);
        return ERROR_TREE_READ_INVALID;
    }

    if (state_prev == READ_LINE_SUCCESS) {
        tree_free(tree);
        snprintf(err_msg, size_err_msg, "Deleted address at position %lu", i);
        return ERROR_TREE_READ_INVALID;
    }

    tree->alloc_len = i;
    fclose(in_curr_file);
    if (in_prev_file != NULL) {
        fclose(in_prev_file);
    }

    return SUCCESS_TREE_READ;
}

// Combine a subset of the nodes from one level to create the nodes in the next level. On call, len contains
// the number of nodes being processed, and on return, len is used to return the number of combined nodes.
// Always returns EXIT_SUCCESS. There is no possibility of failure.
int compute_proof_level(MerkleNode *from_nodes, MerkleNode *to_nodes, unsigned long *len, int level) {
    unsigned long init_len = *len;
    unsigned long fin_len = 0;

    for (unsigned long i = 0; i < init_len; i++) {
        // The input to the compression hash function
        unsigned char hash_val[VALUE_SIZE * 2] = {0};
        // The byte index into the label for the current level.
        unsigned int bytes = (unsigned int) ((level - 1) / 8);

        if (((((from_nodes + i)->label[bytes]) >> (7 - ((level - 1) % 8))) & 1) == 0) {  // Check if last bit is zero => is left sibling
            memcpy(hash_val, (from_nodes + i)->value, VALUE_SIZE);
            if (i + 1 < init_len && node_is_next_sibling(from_nodes + i, level)) {  // The two are sibling, join into one node
                i++;                                                                // Switch to the sibling
                memcpy(hash_val + VALUE_SIZE, (from_nodes + i)->value, VALUE_SIZE);
            }
        } else {  // Is right sibling
            memcpy(hash_val + VALUE_SIZE, (from_nodes + i)->value, VALUE_SIZE);
        }

        sha256(hash_val, VALUE_SIZE * 2, (to_nodes + fin_len)->value);
        memcpy((to_nodes + fin_len)->label, (from_nodes + i)->label, LABEL_SIZE);
        fin_len++;
    }

    *len = fin_len;
    return EXIT_SUCCESS;
}

int compute_proof_tree(MerkleTree *tree, int start_level, int end_level, int thread_num) {
    tree->alloc_len = tree->length[start_level];

    for (int level = start_level; level > end_level; level--) {

        if (!tree_alloc_level(tree, level - 1)) {
            return EXIT_MEMORY;
        }

        compute_proof_level(tree->levels[level], tree->levels[level - 1], &tree->alloc_len, level);

        free(tree->levels[level]);
        tree->levels[level] = NULL;
        tree->length[level] = 0;

        tree->length[level - 1] = tree->alloc_len;
    }

    return EXIT_SUCCESS;
}

int compute_proof_thread(Buffer *start, Buffer *end, int thread_num) {
    MerkleTree *local_tree = new_tree();
    if (local_tree == NULL) {
        tree_free(local_tree);
        return EXIT_FAILURE;
    }

    local_tree->alloc_len = *(start->num);
    local_tree->length[LABEL_SIZE * 8] = *(start->num);

    if (!tree_alloc_level(local_tree, LABEL_SIZE * 8)) {
        tree_free(local_tree);
        return EXIT_MEMORY;
    }

    memcpy(local_tree->levels[LABEL_SIZE * 8], start->data, *(start->num) * sizeof(MerkleNode));

    buffer_free(start);

    int compute_proof_tree_code = compute_proof_tree(local_tree, LABEL_SIZE * 8, THREAD_END_LEVEL, thread_num);
    if (compute_proof_tree_code != EXIT_SUCCESS) {
        tree_free(local_tree);
        return compute_proof_tree_code;
    }

    memcpy(end->data, local_tree->levels[THREAD_END_LEVEL], local_tree->length[THREAD_END_LEVEL] * sizeof(MerkleNode));

    *end->num = local_tree->length[THREAD_END_LEVEL];

    tree_free(local_tree);

    return EXIT_SUCCESS;
}

// Actually spawn the threads to do the threaded work
int compute_proof_manager(Buffer *buffers_start, Buffer *buffers_end, int num_forks, char *err_msg, size_t size_err_msg) {
    int result = 0;
    int process;

    // Despite the "thread" terminology, use processes
    for (process = 0; process < num_forks; process++) {
        result = fork();

        if (result <= 0) {
            break;
        }
    }

    if (result == 0) {  // We are in child process
        int status = compute_proof_thread(&buffers_start[process], &buffers_end[process], process);
        exit(status);
    }

    // We are in parent process
    int status;
    bool error = false;
    bool memoryError = false;

    // Release all buffers from the parent
    buffers_free_all(buffers_start);

    for (int i = 0; i < process; i++) {  // Wait for all spawned processes
        int pid = wait(&status);

        if (status != EXIT_SUCCESS) {
            error = true;
            if (status == EXIT_MEMORY) {
                memoryError = true;
            }
        }
    }

    if (error) {
        snprintf(err_msg, size_err_msg, "Subprocess exited with failure code");
        if (memoryError) {
            return EXIT_MEMORY;
        }
        return EXIT_FAILURE;
    }

    if (process != num_forks) {
        snprintf(err_msg, size_err_msg, "Error in forking");
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}

int tree_compute_proof(MerkleTree *tree, char *err_msg, size_t size_err_msg) {
    // Compute in parallel up to THREAD_END_LEVEL, then compute the last levels sequentially
#ifdef __unix__
    int num_forks = get_nprocs();
#elif __APPLE__
    int num_forks = sysconf(_SC_NPROCESSORS_ONLN);
#endif

    if (tree->levels[LABEL_SIZE * 8] == NULL) {
        snprintf(err_msg, size_err_msg, "Invalid tree: bottom level is empty");
        return EXIT_FAILURE;
    }

    // Follow typical pattern of leaving one core for IO
    if (num_forks > 1) {
        num_forks--;
    }

    if (num_forks > MAX_CONCURRENCY) {
        num_forks = MAX_CONCURRENCY;
    }

    // Split work across threads
    Buffer start_buffers[MAX_CONCURRENCY];
    Buffer end_buffers[MAX_CONCURRENCY];

    int fork_ctr = 0;
    unsigned long tot_elements = tree->length[LABEL_SIZE * 8];
    unsigned long optimal_size = tot_elements / num_forks;

    // Since we search forward-only for the cutting point, make starting point size for search slightly
    // smaller such that we don't starve the last thread.
    optimal_size = optimal_size - (optimal_size / 1000);

    if (optimal_size <= 0) {
        optimal_size = 1;  // Ensure there is at least one element
    }

    for (unsigned long pos = 0; pos < tot_elements && fork_ctr < num_forks; fork_ctr++) {
        unsigned char *end_label, *start_label = (tree->levels[LABEL_SIZE * 8] + pos)->label;
        unsigned long start = pos;
        pos += optimal_size;

        // If last thread give the remaining load
        if (fork_ctr == num_forks - 1) {
            pos = tree->length[LABEL_SIZE * 8] - 1;
        } else {
            // Apply a boundary to pos
            if (pos >= tree->length[LABEL_SIZE * 8]) {
                // Don't subtract 1 as in the last thread case as that will be subtracted later
                pos = tree->length[LABEL_SIZE * 8];
            }

            // Starting from the optimal point find first element that is in the next subtree
            // (considering all the sub-trees from the level THREAD_END_LEVEL)
            unsigned char *optimal_label = (tree->levels[LABEL_SIZE * 8] + pos)->label;
            for (; pos < tree->length[LABEL_SIZE * 8]; pos++) {
                end_label = (tree->levels[LABEL_SIZE * 8] + pos)->label;
                // Compare 2 bytes, since THREAD_END_LEVEL is 16
                if (optimal_label[0] != end_label[0] || optimal_label[1] != end_label[1]) {
                    break;
                }
            }

            // Since we interrupt when the element is in next group we need to decrement
            pos--;
        }

        end_label = (tree->levels[LABEL_SIZE * 8] + pos)->label;
        unsigned long start_buffer_len = pos - start + 1;
        // In the worst case, every node at THREAD_END_LEVEL will be present, so leave enough room for all of them
        int end_buffer_len = ((end_label[0] - start_label[0]) << 8) + (end_label[1] - start_label[1]) + 1;

        if (buffer_alloc(&start_buffers[fork_ctr], start_buffer_len, fork_ctr, 0) != EXIT_SUCCESS ||
            buffer_alloc(&end_buffers[fork_ctr], end_buffer_len, fork_ctr, 1) != EXIT_SUCCESS) {
            buffers_free_all(start_buffers);
            buffers_free_all(end_buffers);
            snprintf(err_msg, size_err_msg, "Unable to allocate memory for buffer %d", fork_ctr);
            return EXIT_MEMORY;
        }

        // Copy data to start buffer for thread
        memcpy(start_buffers[fork_ctr].data, (tree->levels[LABEL_SIZE * 8] + start), start_buffer_len * sizeof(MerkleNode));

        pos++;
    }
    num_forks = fork_ctr;
    free(tree->levels[LABEL_SIZE * 8]);
    tree->levels[LABEL_SIZE * 8] = NULL;
    tree->length[LABEL_SIZE * 8] = 0;

    // Threading will solve the problem until level THREAD_END_LEVEL
    int compute_proof_manager_code = compute_proof_manager(start_buffers, end_buffers, num_forks, err_msg, size_err_msg);
    if (compute_proof_manager_code == EXIT_SUCCESS) {
        tree->alloc_len = 0;  // Compute how many nodes we need to store
        for (int i = 0; i < num_forks; i++) {
            tree->alloc_len += *(end_buffers[i].num);
        }

        if (!tree_alloc_level(tree, THREAD_END_LEVEL)) {
            buffers_free_all(end_buffers);
            snprintf(err_msg, size_err_msg, "Unable to allocate memory for level %d", THREAD_END_LEVEL);
            return EXIT_MEMORY;
        }

        tree->length[THREAD_END_LEVEL] = 0;
        for (int i = 0; tree->length[THREAD_END_LEVEL] < tree->alloc_len && i < num_forks; i++) {
            memcpy((tree->levels[THREAD_END_LEVEL] + tree->length[THREAD_END_LEVEL]), end_buffers[i].data,
                   *(end_buffers[i].num) * sizeof(MerkleNode));

            tree->length[THREAD_END_LEVEL] += *(end_buffers[i].num);
        }
        buffers_free_all(end_buffers);
    } else {
        buffers_free_all(start_buffers);
        buffers_free_all(end_buffers);
        snprintf(err_msg, size_err_msg, "Unable to compute proof");
        return compute_proof_manager_code;
    }

    return compute_proof_tree(tree, THREAD_END_LEVEL, 0, 0);
}

unsigned char *tree_get_root(MerkleTree *tree) {
    if (tree->levels[0] == NULL) {
        return NULL;
    }

    return tree->levels[0]->value;
}
