// Package server offers functions to run a key transparency monitor server.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"ktauditingserver/common"
	"net/http"
	"time"
)

// CertObserverClient is an http client to interact with the
// key transparency monitor.
type CertObserverClient struct {
	httpClient common.HTTPClient
	domain     string
	ctx        context.Context
}

// NewCertObserverClient creates a new http observer client.
func NewCertObserverClient(url string) *CertObserverClient {
	return &CertObserverClient{
		httpClient: &http.Client{},
		domain:     url,
		ctx:        context.Background(),
	}
}

// PostCertificate reports a freshly observed key transparency certificate to the server.
func (c *CertObserverClient) PostCertificate(cert *NewCertificateReceived) error {
	context, cancel := context.WithTimeout(c.ctx, 10*time.Second)
	defer cancel()
	url := fmt.Sprintf("%s/certificate", c.domain)
	data, err := json.Marshal(cert)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req = req.WithContext(context)
	_, err = common.DoHTTPRequest(c.httpClient, req)
	if err != nil {
		return err
	}
	return nil
}
