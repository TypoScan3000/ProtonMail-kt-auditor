package auditor_test

import (
	monitor "ktauditingserver/auditor"
	"ktauditingserver/ktproton"
	"testing"
)

func TestMonitor(t *testing.T) {
	testPath := t.TempDir()
	store := monitor.NewDirectoryStateStore(testPath)
	protonAPI, server := ktproton.GetMockClient()
	defer server.Close()

	newState, err := monitor.OnNewCertificateObserved(
		testCertificates[0],
		store,
		protonAPI,
		"keytransparency.ch",
		1,
	)
	if err != nil {
		t.Fatal(err)
	}
	err = store.StoreState(newState)
	if err != nil {
		t.Fatal(err)
	}

	newState, err = monitor.OnNewCertificateObserved(
		testCertificates[1],
		store,
		protonAPI,
		"keytransparency.ch",
		1,
	)
	if err != nil {
		t.Fatal(err)
	}
	err = store.StoreState(newState)
	if err != nil {
		t.Fatal(err)
	}
}
