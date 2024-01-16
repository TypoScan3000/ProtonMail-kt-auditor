package server

import (
	"context"
	"fmt"
	"ktauditingserver/auditor"
	"time"

	"k8s.io/klog/v2"
)

const ktTreeVerifierName = "KtTreeVerifier"
const treeStatePollInterval = 10 * time.Minute

type ktTreeVerifierConfig struct {
	StateStore auditor.StateStore
	TreeLoader auditor.KtTreeLoader
	Notifier   auditor.Notifiers
	Context    context.Context
}

func handleTreeVerificationError(state *auditor.State, notifier auditor.Notifier, err error) {
	switch e := err.(type) {
	case *auditor.ErrTreeVerificationFailed:
		klog.Errorf("%s: %s",
			ktTreeVerifierName,
			e.Err.Error(),
		)
	case *auditor.ErrTreeVerificationHashComparisonFailed:
		klog.Errorf("%s: Tree hash did not match verified epoch: got: %s: expected: %s",
			ktTreeVerifierName,
			e.Hash,
			e.ExpectedHash,
		)
	default:
		klog.Errorf("%s: Error in verifying tree: %v", ktTreeVerifierName, err)
	}
	if err := notifier.Notify(state, err); err != nil {
		klog.Errorf("%s: Failed to notify error: %v", ktTreeVerifierName, err)
	}
}

func waitForTreeVerification(ctx context.Context, stateLoader auditor.StateLoader) (epochID int, err error) {
	context, cancel := context.WithCancel(ctx)
	defer cancel()
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			klog.Infof("%s: Polling for next epoch to verify", ktTreeVerifierName)
			ticker.Reset(treeStatePollInterval)
			stateLoader.Lock().RLock()
			rootState, err := stateLoader.GetRootState()
			stateLoader.Lock().RUnlock()
			if err != nil {
				klog.Errorf("%s: Failed to load root state: %v", ktTreeVerifierName, err)
				continue
			}
			if rootState.TreeVerifiedEpoch == 0 {
				if rootState.StartEpoch > 0 {
					switch {
					case rootState.StartEpoch == 1 && rootState.VerifiedEpoch > 0:
						// The auditor started at the first epoch
						// Verify the tree of the first epoch
						return 1, nil
					case rootState.StartEpoch > 1 && rootState.VerifiedEpoch > rootState.StartEpoch:
						// The auditor started at an epoch greater than 1
						// Verify the tree transition of the start epoch to the following epoch
						return rootState.StartEpoch + 1, nil
					}
				}
			} else {
				if rootState.TreeVerifiedEpoch+1 <= rootState.VerifiedEpoch {
					return rootState.TreeVerifiedEpoch + 1, nil
				}
			}
		case <-context.Done():
			return 0, fmt.Errorf("tree verification wait stopped")
		}
	}
}

func startTreeVerification(config *ktTreeVerifierConfig) (err error) {
	for {
		klog.Infof("%s: Waiting for next epoch to verify", ktTreeVerifierName)
		epochIDToVerify, err := waitForTreeVerification(config.Context, config.StateStore)
		if err != nil {
			return err
		}
		klog.Infof("%s: Start to verify key transparency tree for epoch %d", ktTreeVerifierName, epochIDToVerify)
		verifyState, err := auditor.OnNewTreeToVerify(
			config.Context,
			epochIDToVerify,
			config.StateStore,
			config.TreeLoader,
		)
		if err != nil && verifyState == nil {
			klog.Errorf("%s: Verification failed due to an unexpected error: %v", ktTreeVerifierName, err)
			continue
		}
		if err != nil {
			handleTreeVerificationError(verifyState, config.Notifier, err)
		} else {
			klog.Infof("%s: Tree for epoch %d successfully verified", ktTreeVerifierName, epochIDToVerify)
		}
		config.StateStore.Lock().Lock()
		if err := config.StateStore.StoreState(verifyState); err != nil {
			klog.Errorf("%s: Failed to store new state for epoch %d after verifying the tree",
				ktTreeVerifierName,
				verifyState.EpochID,
			)
		}
		config.StateStore.Lock().Unlock()
		if err := config.TreeLoader.RemoveTreeIfExists(verifyState.EpochID - 1); err != nil {
			klog.Errorf("%s: Unexpected error in removing tree: %v",
				ktTreeVerifierName,
				err,
			)
		}
	}
}
