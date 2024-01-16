package tree_test

import (
	"encoding/hex"
	"ktauditingserver/tree"
	"testing"
)

func TestVerifyEpochTree(t *testing.T) {
	const expectedRoot = "76be7248a79132173c7f6246d6f62aafe75faf318ef31cb4263ef528f541ca6d"
	root, err := tree.VerifyEpochTree(
		2,
		1,
		"./testdata/single_leaf",
		"./testdata/multi_leaf",
	)
	if err != nil {
		t.Fatal(err)
	}
	hexRoot := hex.EncodeToString(root)
	if hexRoot != expectedRoot {
		t.Fatalf("expected root: %s, got: %s", expectedRoot, hexRoot)
	}
}

func TestVerifyEpochTreeSingle(t *testing.T) {
	const expectedRoot = "240abf2a45994ad3cb42b4feabc76b19d6d7652e3dff2aad84efb36bb09ffb3d"
	root, err := tree.VerifyEpochTree(
		1,
		1,
		"",
		"./testdata/single_leaf",
	)
	if err != nil {
		t.Fatal(err)
	}
	hexRoot := hex.EncodeToString(root)
	if hexRoot != expectedRoot {
		t.Fatalf("expected root: %s, got: %s", expectedRoot, hexRoot)
	}
}

func TestVerifyEpochTreeError(t *testing.T) {
	const expectedErrorMessage = "failed to read tree: deleted address at position 0"
	_, err := tree.VerifyEpochTree(
		2,
		1,
		"./testdata/multi_leaf",
		"./testdata/single_leaf",
	)
	if err == nil {
		t.Fatal("should display an error")
	}
	if e, ok := err.(*tree.ErrTreeRead); ok {
		if e.Error() != expectedErrorMessage {
			t.Fatal("wrong error message")
		}
	} else {
		t.Fatal("wrong error message type")
	}
}
