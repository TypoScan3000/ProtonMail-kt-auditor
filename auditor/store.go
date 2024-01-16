package auditor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const (
	rootStateFileName = "root_state.json"
	epochFilePrefix   = "state_epoch_"
)

// RootState represents the global monitor state.
type RootState struct {
	StartEpoch        int `json:"StartEpochId"`
	VerifiedEpoch     int `json:"VerifiedEpochId"`
	TreeVerifiedEpoch int `json:"TreeVerifiedEpochId"`
	LatestEpoch       int `json:"LatestEpochId"`
}

// DirectoryStateStore defines a storage that stores the monitor state in a directory
// of the file system.
type DirectoryStateStore struct {
	directoryPath string
	lock          *sync.RWMutex
}

// NewDirectoryStateStore creates a new directory store in the given path.
func NewDirectoryStateStore(path string) *DirectoryStateStore {
	return &DirectoryStateStore{
		directoryPath: path,
		lock:          &sync.RWMutex{},
	}
}

func (ds *DirectoryStateStore) updateRoot(rootState *RootState) error {
	path := filepath.Clean(filepath.Join(ds.directoryPath, rootStateFileName))
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := json.MarshalIndent(rootState, "", " ")
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	return nil
}

func (ds *DirectoryStateStore) fileExists(name string) bool {
	path := filepath.Join(ds.directoryPath, name)
	_, err := os.Stat(path)
	return err == nil
}

// GetRootState returns the current root state, which contains global information
// about the monitor state. Creates a default root state if it not exists.
func (ds *DirectoryStateStore) GetRootState() (*RootState, error) {
	if !ds.fileExists(rootStateFileName) {
		if err := ds.updateRoot(&RootState{}); err != nil {
			return nil, err
		}
	}
	path := filepath.Join(ds.directoryPath, rootStateFileName)
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	var mainState RootState
	if err := json.Unmarshal(data, &mainState); err != nil {
		return nil, err
	}
	return &mainState, nil
}

// LoadState loads the monitor epoch state for the given epochID.
// Returns nil and no error if the state does not exist.
func (ds *DirectoryStateStore) LoadState(epochID int) (state *State, err error) {
	fileName := fmt.Sprintf("%s%d.json", epochFilePrefix, epochID)
	if !ds.fileExists(fileName) {
		return nil, nil
	}
	path := filepath.Join(ds.directoryPath, fileName)
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	var mainState State
	if err := json.Unmarshal(data, &mainState); err != nil {
		return nil, err
	}
	return &mainState, nil
}

// LatestVerifiedState loads the monitor state of the most recent verified epoch.
func (ds *DirectoryStateStore) LatestVerifiedState() (state *State, err error) {
	rootState, err := ds.GetRootState()
	if err != nil {
		return nil, err
	}
	return ds.LoadState(rootState.VerifiedEpoch)
}

// LatestState loads the monitor state of the most recent observed epoch.
// The returned state might not be verified.
func (ds *DirectoryStateStore) LatestState() (state *State, err error) {
	rootState, err := ds.GetRootState()
	if err != nil {
		return nil, err
	}
	return ds.LoadState(rootState.LatestEpoch)
}

func (ds *DirectoryStateStore) storeUnverifiedState(state *State) error {
	currentRootState, err := ds.GetRootState()
	if err != nil {
		return err
	}
	if err := ds.updateState(state); err != nil {
		return err
	}
	if currentRootState.LatestEpoch < state.EpochID {
		currentRootState.LatestEpoch = state.EpochID
		return ds.updateRoot(currentRootState)
	}
	return nil
}

// StoreUnverifiedStateOrIgnore stores the provided non-verified state or ignores it
// if the state already exists in the store.
func (ds *DirectoryStateStore) StoreUnverifiedStateOrIgnore(state *State) error {
	if state.Verified {
		return errors.New("state is verified")
	}
	fileName := fmt.Sprintf("%s%d.json", epochFilePrefix, state.EpochID)
	currentRootState, err := ds.GetRootState()
	if err != nil {
		return err
	}
	if !ds.fileExists(fileName) {
		if err := ds.updateState(state); err != nil {
			return err
		}
		if currentRootState.LatestEpoch < state.EpochID {
			currentRootState.LatestEpoch = state.EpochID
			return ds.updateRoot(currentRootState)
		}
	}
	return nil
}

func (ds *DirectoryStateStore) storeVerifiedState(state *State) error {
	currentRootState, err := ds.GetRootState()
	if err != nil {
		return err
	}
	if err := ds.updateState(state); err != nil {
		return err
	}
	switch {
	case state.FirstVerifiedEpoch && currentRootState.StartEpoch == 0:
		// First recorded state to verify from
		currentRootState.StartEpoch = state.EpochID
		currentRootState.VerifiedEpoch = state.EpochID
		if state.EpochID > currentRootState.LatestEpoch {
			currentRootState.LatestEpoch = state.EpochID
		}
		return ds.updateRoot(currentRootState)
	case currentRootState.VerifiedEpoch < state.EpochID:
		// Update the latest verified epoch in the root state
		currentRootState.VerifiedEpoch = state.EpochID
		if state.EpochID > currentRootState.LatestEpoch {
			currentRootState.LatestEpoch = state.EpochID
		}
		return ds.updateRoot(currentRootState)
	}
	return nil
}

func (ds *DirectoryStateStore) storeTreeVerifiedState(state *State) error {
	currentRootState, err := ds.GetRootState()
	if err != nil {
		return err
	}
	if err := ds.updateState(state); err != nil {
		return err
	}
	if currentRootState.TreeVerifiedEpoch < state.EpochID {
		currentRootState.TreeVerifiedEpoch = state.EpochID
		return ds.updateRoot(currentRootState)
	}
	return nil
}

// StoreState updates the store with the given state.
func (ds *DirectoryStateStore) StoreState(state *State) error {
	if state.TreeVerified {
		return ds.storeTreeVerifiedState(state)
	}
	if state.Verified {
		return ds.storeVerifiedState(state)
	}
	return ds.storeUnverifiedState(state)
}

// Lock returns a read-write lock shared among the storage users.
func (ds *DirectoryStateStore) Lock() *sync.RWMutex {
	return ds.lock
}

func (ds *DirectoryStateStore) updateState(state *State) error {
	fileName := fmt.Sprintf("%s%d.json", epochFilePrefix, state.EpochID)
	path := filepath.Clean(filepath.Join(ds.directoryPath, fileName))
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := json.MarshalIndent(state, "", " ")
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	return nil
}
