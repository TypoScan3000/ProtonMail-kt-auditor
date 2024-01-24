// Package tree offers functions to handle and verify key transparency trees.
package tree

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"ktauditingserver/common"
	"net/http"
	"os"
	"path/filepath"
)

const (
	apiVersion int = 1
	treeName       = "epoch_tree"

	labelSize    = 32
	rawValueSize = 36
	rawEntry     = labelSize + rawValueSize
)

type operation byte

const (
	add    operation = 1
	remove operation = 2
)

// Loader represents a client that allows to interact with
// Proton's key transparency api.
type Loader struct {
	hostURI       string
	httpClient    common.HTTPClient
	directoryPath string
}

// NewTreeLoader creates a new tree loader.
func NewTreeLoader(
	hostURL string,
	directoryPath string,
	client common.HTTPClient,
) *Loader {
	return &Loader{
		hostURI:       hostURL,
		httpClient:    client,
		directoryPath: directoryPath,
	}
}

func (c *Loader) fileExists(name string) bool {
	path := filepath.Join(c.directoryPath, name)
	_, err := os.Stat(path)
	return err == nil
}

func (c *Loader) loadTreeForEpoch(ctx context.Context, epochID int, writer io.Writer, diff bool) (err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	url := fmt.Sprintf("%s/kt/epoch.%d.%d", c.hostURI, apiVersion, epochID)
	if diff {
		url = fmt.Sprintf("%s.diff", url)
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req = req.WithContext(ctx)
	response, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return common.RspError{
			Err:        fmt.Errorf("got HTTP Status %v", response.Status),
			StatusCode: response.StatusCode,
			Body:       nil,
		}
	}
	if _, err := io.Copy(writer, response.Body); err != nil {
		return err
	}
	return nil
}

func (c *Loader) handleDiff(epochID int, diffFilePath string, treeFilePath string) (filePath string, err error) {
	defer os.Remove(diffFilePath)

	diffFile, err := os.Open(filepath.Clean(diffFilePath))
	if err != nil {
		return "", err
	}
	defer diffFile.Close()

	treeFile, err := os.Open(filepath.Clean(treeFilePath))
	if err != nil {
		return "", err
	}
	defer treeFile.Close()

	filename := fmt.Sprintf("%s_%d.bin", treeName, epochID)
	path := filepath.Clean(filepath.Join(c.directoryPath, filename))
	outTreeFile, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return "", err
	}

	outTreeFileWriter := bufio.NewWriter(outTreeFile)
	if err := createTreeFileFromDiff(bufio.NewReader(treeFile), bufio.NewReader(diffFile), outTreeFileWriter); err != nil {
		_ = outTreeFile.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := outTreeFileWriter.Flush(); err != nil {
		_ = outTreeFile.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := outTreeFile.Close(); err != nil {
		return "", err
	}

	return path, nil
}

// LoadTree loads the key transparency tree from the file system or if not present
// from the proton kt epoch tree api.
func (c *Loader) LoadTree(ctx context.Context, epochID int) (filePath string, err error) {
	previousFilename := fmt.Sprintf("%s_%d.bin", treeName, epochID-1)
	previousPath := filepath.Clean(filepath.Join(c.directoryPath, previousFilename))
	doDiff := c.fileExists(previousFilename)

	filename := fmt.Sprintf("%s_%d.bin", treeName, epochID)
	path := filepath.Clean(filepath.Join(c.directoryPath, filename))
	if c.fileExists(filename) {
		return path, nil
	}
	if doDiff {
		filename = fmt.Sprintf("%s_%d.diff", treeName, epochID)
		path = filepath.Clean(filepath.Join(c.directoryPath, filename))
	}
	treeFile, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return "", err
	}
	if err := c.loadTreeForEpoch(ctx, epochID, treeFile, doDiff); err != nil {
		_ = treeFile.Close()
		defer os.Remove(path)
		return "", err
	}
	if err := treeFile.Close(); err != nil {
		return "", err
	}
	if doDiff {
		return c.handleDiff(epochID, path, previousPath)
	}
	return path, nil
}

// RemoveTreeIfExists removes the tree from the file system if it exists.
func (c *Loader) RemoveTreeIfExists(epochID int) (err error) {
	filename := fmt.Sprintf("%s_%d.bin", treeName, epochID)
	if !c.fileExists(filename) {
		return nil
	}
	path := filepath.Clean(filepath.Join(c.directoryPath, filename))
	return os.Remove(path)
}

type merkleLeafNode struct {
	Label       []byte
	rawLeafNode [rawEntry]byte
}

type diffMerkleLeafNode struct {
	merkleLeafNode
	Op operation
}

func readMerkleLeafNode(reader io.Reader) (*merkleLeafNode, error) {
	var node merkleLeafNode
	if _, err := io.ReadFull(reader, node.rawLeafNode[:]); err != nil {
		return nil, err
	}
	node.Label = node.rawLeafNode[:labelSize]
	return &node, nil
}

func readDiffMerkleLeafNode(reader io.Reader) (*diffMerkleLeafNode, error) {
	var node diffMerkleLeafNode
	var buffer [1]byte
	if _, err := io.ReadFull(reader, buffer[:]); err != nil {
		return nil, err
	}
	node.Op = operation(buffer[0])
	if _, err := io.ReadFull(reader, node.rawLeafNode[:]); err != nil {
		return nil, err
	}
	node.Label = node.rawLeafNode[:labelSize]
	return &node, nil
}

func createTreeFileFromDiff(previousTreeBytes io.Reader, diffBytes io.Reader, treeWriter io.Writer) error {
	currentLeaf, errTree := readMerkleLeafNode(previousTreeBytes)
	currentLeafDiff, errDiff := readDiffMerkleLeafNode(diffBytes)
	for errTree == nil && errDiff == nil {
		compare := bytes.Compare(currentLeaf.Label, currentLeafDiff.Label)
		switch compare {
		case -1:
			// leafLabel < diffLeafLabel
			if _, err := treeWriter.Write(currentLeaf.rawLeafNode[:]); err != nil {
				return err
			}
			currentLeaf, errTree = readMerkleLeafNode(previousTreeBytes)
		case 0:
			// leafLabel == diffLeafLabel
			switch currentLeafDiff.Op {
			case remove:
			case add:
				// Should not happen
				if _, err := treeWriter.Write(currentLeaf.rawLeafNode[:]); err != nil {
					return err
				}
			}
			currentLeaf, errTree = readMerkleLeafNode(previousTreeBytes)
			currentLeafDiff, errDiff = readDiffMerkleLeafNode(diffBytes)
		case 1:
			// leafLabel > diffLeafLabel
			switch currentLeafDiff.Op {
			case remove:
				// Should not happen
			case add:
				if _, err := treeWriter.Write(currentLeafDiff.rawLeafNode[:]); err != nil {
					return err
				}
			}
			currentLeafDiff, errDiff = readDiffMerkleLeafNode(diffBytes)
		}
	}
	if errTree != nil && !errors.Is(errTree, io.EOF) {
		return errTree
	}
	if errDiff != nil && !errors.Is(errDiff, io.EOF) {
		return errDiff
	}
	// Either errTree is EOF or errDiff is EOF
	for errDiff == nil {
		// Diff file is not EOF yet
		if currentLeafDiff.Op == add {
			if _, err := treeWriter.Write(currentLeafDiff.rawLeafNode[:]); err != nil {
				return err
			}
		}
		currentLeafDiff, errDiff = readDiffMerkleLeafNode(diffBytes)
	}
	if !errors.Is(errDiff, io.EOF) {
		return errDiff
	}

	for errTree == nil {
		// Tree file is not EOF yet
		if _, err := treeWriter.Write(currentLeaf.rawLeafNode[:]); err != nil {
			return err
		}
		currentLeaf, errTree = readMerkleLeafNode(previousTreeBytes)
	}
	if !errors.Is(errTree, io.EOF) {
		return errTree
	}

	return nil
}
