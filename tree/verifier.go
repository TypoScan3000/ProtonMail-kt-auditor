package tree

// #include "wrapper.h"
// #include <stdlib.h>
import "C"
import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unsafe"
)

const errorBufferSizeGo = 1024

var (
	// ErrMemory reports a memory allocation error in the c code.
	ErrMemory = errors.New("out of memory error in verification")
	// ErrFileRead reports a file read error in the c code.
	ErrFileRead = errors.New("error in reading file")
)

// ErrTreeRead is thrown if the tree verification fails to read the tree.
type ErrTreeRead struct {
	msg string
}

func (m *ErrTreeRead) Error() string {
	return fmt.Sprintf("failed to read tree: %s", strings.ToLower(m.msg))
}

// ErrCreateProof is thrown if the tree verification fails.
type ErrCreateProof struct {
	msg string
}

func (m *ErrCreateProof) Error() string {
	return fmt.Sprintf("failed to compute tree: %s", strings.ToLower(m.msg))
}

// VerifyEpochTree calls the c code to verify the key transparency trees
// in the given file path.
func VerifyEpochTree(
	epochID int,
	minEpochID int,
	pathToPreviousTree string,
	pathToTree string,
) ([]byte, error) {
	errorBufferSize := C.ulong(errorBufferSizeGo)
	treePath := C.CString(pathToTree)
	defer C.free(unsafe.Pointer(treePath))
	treePathPrevious := C.CString(pathToPreviousTree)
	defer C.free(unsafe.Pointer(treePathPrevious))
	if pathToPreviousTree == "" {
		treePathPrevious = nil
	}

	epochIdC := C.int(epochID)
	minEpochIdC := C.int(minEpochID)

	treeRootPtr := C.malloc(C.TREE_ROOT_SIZE)
	defer C.free(treeRootPtr)

	errorMessage := C.malloc(errorBufferSize)
	defer C.free(errorMessage)

	outCode := C.process_epoch(epochIdC, minEpochIdC, treePathPrevious, treePath, (*C.uchar)(treeRootPtr), (*C.char)(errorMessage), errorBufferSize)

	errorMsgBytes := C.GoBytes(errorMessage, C.int(errorBufferSizeGo))
	n := bytes.IndexByte(errorMsgBytes, 0) // zero terminated string
	if n == -1 {
		n = len(errorMsgBytes)
	}
	switch outCode {
	case C.FAILURE_TREE_READ:
		return nil, &ErrTreeRead{msg: string(errorMsgBytes[:n])}
	case C.FAILURE_PROOF_COMPUTE:
		return nil, &ErrCreateProof{msg: string(errorMsgBytes[:n])}
	case C.FAILURE_MEMORY:
		return nil, ErrMemory
	case C.FAILURE_FILE_READ:
		return nil, ErrFileRead
	}
	return C.GoBytes(treeRootPtr, C.TREE_ROOT_SIZE), nil
}
