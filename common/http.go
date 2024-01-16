package common

import (
	"fmt"
	"io"
	"net/http"
)

// HTTPClient is an interface for an http client.
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// RspError represents an error that occurred when processing a response from the api.
type RspError struct {
	Err        error
	StatusCode int
	Body       []byte
}

// Error formats the RspError instance, focusing on the error.
func (e RspError) Error() string {
	return e.Err.Error()
}

// DoHTTPRequest performs the given http request with the httpClient.
func DoHTTPRequest(httpClient HTTPClient, req *http.Request) ([]byte, error) {
	response, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, RspError{
			Err:        fmt.Errorf("failed to read response body: %v", err),
			StatusCode: response.StatusCode,
			Body:       body,
		}
	}

	if response.StatusCode != http.StatusOK {
		return nil, RspError{
			Err:        fmt.Errorf("got HTTP Status %v", response.Status),
			StatusCode: response.StatusCode,
			Body:       body,
		}
	}
	return body, nil
}
