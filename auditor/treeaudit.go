package auditor

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"ktauditingserver/tree"
	"time"
)

const maxVerifyDuration = 6 * time.Hour

type verificationResult struct {
	treeHash []byte
	err      error
}

// KtTreeLoader manages key transparency trees.
type KtTreeLoader interface {
	// LoadTree loads a key transparency tree for a given epoch and
	// returns a file path where the tree can be accessed.
	LoadTree(ctx context.Context, epochID int) (filePath string, err error)
	// RemoveTreeIfExists removes the tree from the file system if it exists.
	RemoveTreeIfExists(epochID int) (err error)
}

func isOperationalVerificationError(verificationErr error) bool {
	return errors.Is(verificationErr, tree.ErrMemory) ||
		errors.Is(verificationErr, tree.ErrFileRead)
}

// OnNewTreeToVerify handles a new key transparency tree verification.
func OnNewTreeToVerify(
	ctx context.Context,
	epochID int,
	stateStore StateLoader,
	treeLoader KtTreeLoader,
) (updatedState *State, err error) {
	context, cancel := context.WithTimeout(ctx, maxVerifyDuration)
	defer cancel()
	verificationState, err := stateStore.LoadState(epochID)
	if err != nil {
		return nil, fmt.Errorf("failed to load state for epoch: %w", err)
	}
	if !verificationState.Verified {
		return nil, fmt.Errorf("state for epoch %d is not yet verified", epochID)
	}
	var previousTreePath string
	if !verificationState.FirstVerifiedEpoch {
		previousTreePath, err = treeLoader.LoadTree(context, verificationState.EpochID-1)
		if err != nil {
			return nil, fmt.Errorf("failed to load tree of the previous epoch: %w", err)
		}
	}
	treePath, err := treeLoader.LoadTree(context, verificationState.EpochID)
	if err != nil {
		return nil, fmt.Errorf("failed to load tree for epoch: %w", err)
	}

	returnChannel := make(chan verificationResult, 1)

	verificationState.TreeVerified = true
	verificationState.TreeVerifyTime = time.Now().Unix()
	go func() {
		treeHash, err := tree.VerifyEpochTree(
			verificationState.EpochID,
			verificationState.Epoch.StartEpochID,
			previousTreePath,
			treePath,
		)
		returnChannel <- verificationResult{treeHash, err}
	}()

	var treeHashHex string
	select {
	case result := <-returnChannel:
		err = result.err
		if err != nil {
			close(returnChannel)
			if isOperationalVerificationError(err) {
				return nil, err
			}
			failErr := &ErrTreeVerificationFailed{
				EpochID:  epochID,
				TreePath: treePath,
				Err:      err,
			}
			verificationState.Errors = append(verificationState.Errors, NewStateError(failErr))
			return verificationState, failErr
		}
		treeHashHex = hex.EncodeToString(result.treeHash)
		close(returnChannel)

	case <-context.Done():
		close(returnChannel)
		return nil, fmt.Errorf("tree verification was interrupted or timed out")
	}

	if treeHashHex != verificationState.Epoch.TreeHash {
		failErr := &ErrTreeVerificationHashComparisonFailed{
			EpochID:      epochID,
			ExpectedHash: verificationState.Epoch.TreeHash,
			Hash:         treeHashHex,
		}
		verificationState.Errors = append(verificationState.Errors, NewStateError(failErr))
		return verificationState, failErr
	}
	return verificationState, nil
}
