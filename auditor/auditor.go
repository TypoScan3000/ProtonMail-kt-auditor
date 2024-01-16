package auditor

import (
	"context"
	"encoding/hex"
	"fmt"
	"ktauditingserver/common"
	"ktauditingserver/ctstate"
	"ktauditingserver/ktproton"
	"sync"
	"time"
)

// ProtonKTAPI type is used for retrieving epoch information
// from the Proton key transparency api.
type ProtonKTAPI interface {
	GetEpoch(epochID int) (epochResponse *ktproton.EpochResponse, err error)
	GetEpochWithRetry(epochID int, numberOfTrials int, duration time.Duration) (epochResponse *ktproton.EpochResponse, err error)
	GetEpochsSince(startEpoch int) (<-chan ktproton.EpochSincePage, context.CancelFunc)
}

// StateLoader is used to load the monitor state.
type StateLoader interface {
	Lock() *sync.RWMutex
	GetRootState() (*RootState, error)
	LoadState(epochID int) (state *State, err error)
	LatestVerifiedState() (state *State, err error)
	LatestState() (state *State, err error)
}

// StateWriter is used to update the monitor state.
type StateWriter interface {
	Lock() *sync.RWMutex
	StoreState(state *State) error
	StoreUnverifiedStateOrIgnore(state *State) error
}

// StateStore is used to load or update monitor state.
type StateStore interface {
	StateLoader
	StateWriter
}

const allowedFutureEpochWindow = 1000

// OnNewCertificateObserved checks if a newly
// observed key transparency certificate from the ct log
// conforms with the monitor state and is valid.
// Returns the updated kt state and a non-nil error if the certificate
// is invalid.
func OnNewCertificateObserved(
	observedCert *ctstate.CtCertificate,
	stateStore StateLoader,
	api ProtonKTAPI,
	ktBaseDomain string,
	ktVersion int,
) (updatedState *State, err error) {
	fingerprintObservedCert := common.FingerprintHex(observedCert.Certificate)
	domain, err := ktproton.ParseKtDomain(observedCert.Certificate.Subject.CommonName, "")
	if err != nil {
		return nil, ErrNoKtDomainFound
	}
	claimedEpochID := domain.EpochID

	// Latest verified state by the monitor.
	updatedState, err = stateStore.LatestVerifiedState()
	if err != nil {
		return nil, err
	}

	if updatedState == nil {
		// No state yet, create the initial one.
		epochResponse, err := api.GetEpoch(claimedEpochID)
		if err != nil {
			return nil, fmt.Errorf("no epoch state found for certificate %s: %w", fingerprintObservedCert, err)
		}
		updatedState = NewState(claimedEpochID, ktBaseDomain, ktVersion, epochResponse)
		updatedState.FirstVerifiedEpoch = true
	}

	switch {
	case updatedState.EpochID == claimedEpochID && updatedState.FirstVerifiedEpoch && !updatedState.Verified:
		// updatedState is the first state and unverified.
		if err := updatedState.AppendCert(observedCert.Certificate); err != nil {
			return nil, err
		}
		return updatedState, nextStateValidation(nil, updatedState)
	case claimedEpochID <= updatedState.EpochID:
		// Certificate observed from a existing verified epoch.
		updatedState, err := stateStore.LoadState(claimedEpochID)
		if err != nil {
			return nil, err
		}
		if updatedState == nil {
			return nil, fmt.Errorf("no monitor state found for certificate %s", fingerprintObservedCert)
		}
		if err := updatedState.AppendAndValidateObservedCert(observedCert.Certificate); err != nil {
			return updatedState, err
		}
		return updatedState, nil
	case claimedEpochID > updatedState.EpochID+1 && claimedEpochID <= updatedState.EpochID+allowedFutureEpochWindow:
		// The certificate is in the future. If it is within the allowed window
		// we create an unverified state that is verified once reached.
		futureEpochState, err := stateStore.LoadState(claimedEpochID)
		if err != nil {
			return nil, err
		}
		if futureEpochState == nil {
			epochResponse, err := api.GetEpoch(claimedEpochID)
			if err != nil {
				return nil, fmt.Errorf("no epoch state found for certificate %s: %w", fingerprintObservedCert, err)
			}
			futureEpochState = NewState(claimedEpochID, ktBaseDomain, ktVersion, epochResponse)
		}
		if err := futureEpochState.AppendCert(observedCert.Certificate); err != nil {
			return nil, err
		}
		return futureEpochState, nil
	case claimedEpochID > updatedState.EpochID+allowedFutureEpochWindow:
		return nil, fmt.Errorf("current monitor epoch is %d, epoch %d in certificate %s skips state",
			updatedState.EpochID,
			claimedEpochID,
			fingerprintObservedCert,
		)
	}

	// claimedEpochId == updatedState.EpochId+1
	nextEpochState, err := stateStore.LoadState(claimedEpochID)
	if err != nil {
		return nil, err
	}
	if nextEpochState == nil {
		// Create new monitor state for next epoch.
		epochResponse, err := api.GetEpochWithRetry(claimedEpochID, 4, 30*time.Second)
		if err != nil {
			return nil, fmt.Errorf("no epoch state found for certificate %s: %w", fingerprintObservedCert, err)
		}
		nextEpochState = NewState(claimedEpochID, ktBaseDomain, ktVersion, epochResponse)
	}
	// Append the certificate to the state without verifying it yet.
	if err := nextEpochState.AppendCert(observedCert.Certificate); err != nil {
		return nil, err
	}
	// Verify that the state is valid and the certificate matches given the previous state.
	if err = nextStateValidation(updatedState, nextEpochState); err != nil {
		return nextEpochState, err
	}
	return nextEpochState, nil
}

func nextStateValidation(previousState, currentState *State) (err error) {
	if previousState != nil && !previousState.Verified {
		return fmt.Errorf("previous epoch state is not verified")
	}
	// Check previous epoch has a ct certificate registered.
	if previousState != nil && len(previousState.CtCertificates) < 1 {
		return &ErrPreviousEpochNoCertificate{previousState.EpochID}
	}
	var previousHash []byte
	if previousState != nil {
		previousHash, err = hex.DecodeString(previousState.Epoch.ChainHash)
		if err != nil {
			return fmt.Errorf("previous epoch hash decoding failed: %w", err)
		}
	}
	opts := &CheckEpochOptions{
		PreviousHash: previousHash,
	}
	// Verify that the state is valid
	if err = currentState.CheckEpochStateAndUpdate(opts); err != nil {
		return err
	}
	// Check that the issuer time of the previous epoch is within 72h and positive.
	if previousState != nil && !checkTimeBetweenEpochs(previousState.Epoch.CertificateTime, currentState.Epoch.CertificateTime) {
		err = &ErrEpochTooFarApart{
			LastEpochTime: previousState.Epoch.CertificateTime,
			EpochTime:     currentState.Epoch.CertificateTime,
		}
		currentState.Errors = append(currentState.Errors, NewStateError(err))
		return err
	}

	return nil
}

// NextStateValidation checks if the epoch state with epochID can be verified by checking
// that the state contains at least one unverified observed certificate and
// that the transition from the previous epoch state to the current epoch state is valid.
// The return value verifiable is false if the current state is not ready to be verified.
// If the state is verifiable, the function verifies that the current state is valid and returns
// the updated current state.
func NextStateValidation(stateLoader StateLoader, epochID int) (verifiable bool, updatedState *State, err error) {
	updatedState, err = stateLoader.LoadState(epochID)
	if err != nil {
		return false, nil, err
	}
	if updatedState == nil || len(updatedState.UnverifiedCertificates) < 1 {
		return false, nil, nil
	}
	if updatedState.EpochID != epochID {
		return true, nil, fmt.Errorf("epoch id did not match expected epoch id")
	}
	previousState, err := stateLoader.LoadState(epochID - 1)
	if err != nil {
		return true, nil, err
	}
	err = nextStateValidation(previousState, updatedState)
	if err != nil {
		return true, updatedState, err
	}
	return true, updatedState, nil
}

// PeriodicTimeCheck checks that the latest verified stated is not older than 72 hours
// given the currentTime clock.
func PeriodicTimeCheck(stateLoader StateLoader, currentTime func() time.Time) error {
	now := currentTime()
	latestState, err := stateLoader.LatestVerifiedState()
	if err != nil {
		return fmt.Errorf("no monitor state found for certificate")
	}
	if latestState == nil {
		return nil
	}
	latestEpochTime := time.Unix(latestState.Epoch.CertificateTime, 0)
	diff := now.Sub(latestEpochTime)
	maxDiff, _ := time.ParseDuration("72h")
	if !(diff <= maxDiff) {
		return &ErrNoNewEpochRegistered{latestState.EpochID}
	}
	return nil
}

// PeriodicStateUpdate polls the kt update for the latest epochs
// and stores them as unverified states in the monitor.
func PeriodicStateUpdate(
	stateStore StateStore,
	ktAPI ProtonKTAPI,
	ktBaseDomain string,
	ktVersion int,
) (int, error) {
	latestVerifiedState, err := stateStore.LatestState()
	if err != nil {
		return 0, err
	}
	if latestVerifiedState == nil {
		return 0, nil
	}
	fromEpochID := latestVerifiedState.EpochID + 1
	pageIterator, cancel := ktAPI.GetEpochsSince(fromEpochID)
	for response := range pageIterator {
		if response.Err != nil {
			return 0, response.Err
		}
		for _, epochResponse := range response.MultiEpochResponse.Epochs {
			response := epochResponse
			updatedState := NewState(fromEpochID, ktBaseDomain, ktVersion, &response)
			if err := stateStore.StoreUnverifiedStateOrIgnore(updatedState); err != nil {
				cancel()
				return 0, err
			}
			fromEpochID++
		}
	}
	return fromEpochID - 1, nil
}

func checkTimeBetweenEpochs(previousEpochTimeUnix int64, epochTimeUnix int64) bool {
	previousEpochTime := time.Unix(previousEpochTimeUnix, 0)
	epochTime := time.Unix(epochTimeUnix, 0)
	diff := epochTime.Sub(previousEpochTime)
	maxDiff, _ := time.ParseDuration("72h")
	return diff <= maxDiff && diff > 0
}
