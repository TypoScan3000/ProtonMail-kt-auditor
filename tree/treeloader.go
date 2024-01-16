// Package tree offers functions to handle and verify key transparency trees.
package tree

import (
	"context"
	"fmt"
	"io"
	"ktauditingserver/common"
	"net/http"
	"os"
	"path/filepath"
)

const apiVersion int = 1
const treeName = "epoch_tree"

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

func (c *Loader) loadTreeForEpoch(ctx context.Context, epochID int, writer io.Writer) (err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	url := fmt.Sprintf("%s/kt/epoch.%d.%d", c.hostURI, apiVersion, epochID)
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

// LoadTree loads the key transparency tree from the file system or if not present
// from the proton kt epoch tree api.
func (c *Loader) LoadTree(ctx context.Context, epochID int) (filePath string, err error) {
	filename := fmt.Sprintf("%s_%d.bin", treeName, epochID)
	path := filepath.Clean(filepath.Join(c.directoryPath, filename))
	if c.fileExists(filename) {
		return path, nil
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return "", err
	}
	if err := c.loadTreeForEpoch(ctx, epochID, f); err != nil {
		_ = f.Close()
		defer os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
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
