// Package ktproton implements the core logic for auditing key transparency certificates and epochs.
//
// It offers a key transparency API client, provides functions to inspect
// key transparency ct certificates, and offers helper functions to
// verify key transparency epochs.
package ktproton

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"ktauditingserver/common"
	"net/http"
	"time"
)

const (
	// CILetsEncrypt is the identifier of the Certificate Issuer LetsEncrypt.
	CILetsEncrypt int = 0
	// CIZeroSSL is the identifier of the Certificate Issuer ZeroSSL.
	CIZeroSSL int = 1
)

const apiVersion string = "v1"

// ErrEpochDoesNotExist is returned if no epoch exists for the request.
var ErrEpochDoesNotExist = errors.New("epoch does not exist")

type epochResponseError struct {
	Code  int    `json:"Code"`
	Error string `json:"Error"`
}

// EpochResponse represents a response from the KT api
// to get details for a single epoch.
type EpochResponse struct {
	Code              int    `json:"Code"`
	EpochID           int    `json:"EpochID"`
	TreeHash          string `json:"TreeHash"`
	ChainHash         string `json:"ChainHash"`
	ClaimedTime       int64  `json:"ClaimedTime"`
	Certificate       string `json:"Certificate"`
	CertificateIssuer int    `json:"CertificateIssuer"`
	CertificateTime   int64  `json:"CertificateTime"`
	Domain            string `json:"Domain"`
	StartEpochID      int    `json:"StartEpochID"`
	PrevChainHash     string `json:"PrevChainHash"`
}

// MultiEpochResponse represents a response from the KT api
// to get details for multiple epochs.
type MultiEpochResponse struct {
	Code   int             `json:"Code"`
	Epochs []EpochResponse `json:"Epochs"`
	Total  int             `json:"Total"`
}

// Client represents a client that allows to interact with
// Proton's key transparency api.
type Client struct {
	hostURI    string
	httpClient common.HTTPClient
	ctx        context.Context
}

// NewClient creates a new Proton key transparency API client.
func NewClient(hostURL string, client common.HTTPClient) *Client {
	return &Client{
		hostURI:    hostURL,
		httpClient: client,
		ctx:        context.Background(),
	}
}

// NewClientWithContext creates a new Proton key transparency API client.
func NewClientWithContext(ctx context.Context, hostURL string, client common.HTTPClient) *Client {
	return &Client{
		hostURI:    hostURL,
		httpClient: client,
		ctx:        ctx,
	}
}

// GetEpoch makes a HTTP GET call to the key transparency api to retrieve the
// details for an epoch given its epochID.
func (c *Client) GetEpoch(epochID int) (epochResponse *EpochResponse, err error) {
	context, cancel := context.WithTimeout(c.ctx, 10*time.Second)
	defer cancel()
	url := fmt.Sprintf("%v/api/kt/%v/epochs/%d", c.hostURI, apiVersion, epochID)
	req, err := http.NewRequestWithContext(context, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	body, err := common.DoHTTPRequest(c.httpClient, req)
	if err != nil {
		if rspErr, ok := err.(*common.RspError); ok && rspErr.StatusCode == 400 {
			var epochResponseError epochResponseError
			if jsonErr := json.Unmarshal(rspErr.Body, &epochResponseError); jsonErr != nil {
				return nil, err
			}
			if epochResponseError.Code == 2501 {
				return nil, ErrEpochDoesNotExist
			}
			return nil, err
		}
		return nil, err
	}
	epochResponse = &EpochResponse{}
	if err = json.Unmarshal(body, epochResponse); err != nil {
		return nil, fmt.Errorf("unable to parse response: %v", err)
	}
	return
}

// GetEpochWithRetry makes a HTTP GET call to the key transparency api to retrieve the
// details for an epoch given its epochID.
// Retries up to numberOfTrials if the epoch is not yet available, and sleeps for duration in each retry.
// The sleep duration increases 2x on each retry.
func (c *Client) GetEpochWithRetry(epochID int, numberOfTrials int, duration time.Duration) (epochResponse *EpochResponse, err error) {
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	var round int
	for {
		if round >= numberOfTrials {
			return nil, err
		}
		epochResponse, err = c.GetEpoch(epochID)
		if !errors.Is(err, ErrEpochDoesNotExist) {
			return epochResponse, err
		}
		timer := time.NewTimer(duration)
		select {
		case <-timer.C:
			duration *= 2
		case <-ctx.Done():
			return nil, errors.New("interrupted")
		}
		round++
	}
}

func (c *Client) getEpochsSince(ctx context.Context, startEpoch, page int) (epochResponses *MultiEpochResponse, err error) {
	context, cancel := context.WithTimeout(c.ctx, 10*time.Second)
	defer cancel()
	url := fmt.Sprintf("%v/api/kt/%v/epochs?SinceEpochID=%d&Page=%d", c.hostURI, apiVersion, startEpoch, page)
	req, err := http.NewRequestWithContext(context, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req = req.WithContext(ctx)
	body, err := common.DoHTTPRequest(c.httpClient, req)
	if err != nil {
		if rspErr, ok := err.(*common.RspError); ok && rspErr.StatusCode == 400 {
			var epochResponseError epochResponseError
			if jsonErr := json.Unmarshal(rspErr.Body, &epochResponseError); jsonErr != nil {
				return nil, err
			}
			if epochResponseError.Code == 2501 {
				return nil, ErrEpochDoesNotExist
			}
			return nil, err
		}
		return nil, err
	}
	epochResponses = &MultiEpochResponse{}
	if err = json.Unmarshal(body, epochResponses); err != nil {
		return nil, fmt.Errorf("unable to parse response: %v", err)
	}
	return epochResponses, nil
}

// EpochSincePage represents a batch of epoch responses.
type EpochSincePage struct {
	*MultiEpochResponse
	Err error
}

// GetEpochsSince makes multiple HTTP GET calls to retrieve the details of all epochs from start epoch until
// the current epoch. Data can be retrieved in batches by reading from the returned channel.
func (c *Client) GetEpochsSince(startEpoch int) (<-chan EpochSincePage, context.CancelFunc) {
	queue := make(chan EpochSincePage, 1)
	localCtx, cancel := context.WithCancel(c.ctx)
	go func() {
		defer close(queue)
		for page := 0; ; page++ {
			ctx, cancel := context.WithCancel(localCtx)
			multiEpochResponse, err := c.getEpochsSince(ctx, startEpoch, page)
			cancel()
			if err != nil {
				queue <- EpochSincePage{nil, err}
				break
			}
			if len(multiEpochResponse.Epochs) < 1 {
				break
			}
			queue <- EpochSincePage{
				multiEpochResponse, nil,
			}
		}
	}()
	return queue, cancel
}
