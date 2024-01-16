package ctstate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"ktauditingserver/common"
	"net/http"
	"time"
)

var (
	// ErrNoCertificatesFound is return if a query for a certifacate is not found.
	ErrNoCertificatesFound = errors.New("no certificates found")
)

const crtShDomain = "https://crt.sh"

// SearchResponse is a search response from the crt.sh API.
type SearchResponse struct {
	IssuerCaID     int    `json:"issuer_ca_id"`
	IssuerName     string `json:"issuer_name"`
	CommonName     string `json:"common_name"`
	NameValue      string `json:"name_value"`
	ID             int64  `json:"id"`
	EntryTimestamp string `json:"entry_timestamp"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
	SerialNumber   string `json:"serial_number"`
}

// CrtShClient is used to interact with the crt.sh api.
type CrtShClient struct {
	ktVersion    int
	ktBaseDomain string
	httpClient   common.HTTPClient
	crtShDomain  string
	ctx          context.Context
}

// NewCrtShClient returns a default CrtShClient client.
func NewCrtShClient() *CrtShClient {
	return NewCrtShClientWithContext(context.Background(), 1, "keytransparency.ch")
}

// NewCrtShClientWithContext returns a CrtShClient client with the given parameters.
func NewCrtShClientWithContext(ctx context.Context, ktVersion int, ktDomain string) *CrtShClient {
	return &CrtShClient{
		ktVersion:    ktVersion,
		ktBaseDomain: ktDomain,
		httpClient:   &http.Client{},
		crtShDomain:  crtShDomain,
		ctx:          ctx,
	}
}

func (c *CrtShClient) searchCertificatesForEpoch(epochID int) ([]SearchResponse, error) {
	timeoutContext, cancel := context.WithTimeout(c.ctx, 20*time.Second)
	defer cancel()
	searchDomain := fmt.Sprintf("epoch.%d.%d.%v", epochID, c.ktVersion, c.ktBaseDomain)
	url := fmt.Sprintf("%s/?Identity=%s&output=json", c.crtShDomain, searchDomain)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req = req.WithContext(timeoutContext)
	body, err := common.DoHTTPRequest(c.httpClient, req)
	if err != nil {
		return nil, err
	}

	var searchResponses []SearchResponse
	if err = json.Unmarshal(body, &searchResponses); err != nil {
		return nil, fmt.Errorf("unable to parse response: %v", err)
	}
	return searchResponses, nil
}

func (c *CrtShClient) fetchCertificate(response SearchResponse) (*CtCertificate, error) {
	timeoutContext, cancel := context.WithTimeout(c.ctx, 20*time.Second)
	defer cancel()
	url := fmt.Sprintf("%s/?d=%d", c.crtShDomain, response.ID)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req = req.WithContext(timeoutContext)
	body, err := common.DoHTTPRequest(c.httpClient, req)
	if err != nil {
		return nil, err
	}
	ctCertificates := &CtCertificate{
		Origin: CrtSh,
	}
	ctCertificates.Certificate, err = common.DecodePEMCertificate(body)
	if err != nil {
		return nil, err
	}
	return ctCertificates, nil
}

// CertificatesForEpoch returns all certificates found by crt.sh for the
// given key transparency epoch.
func (c *CrtShClient) CertificatesForEpoch(epochID int) ([]*CtCertificate, error) {
	response, err := c.searchCertificatesForEpoch(epochID)
	if err != nil {
		return nil, err
	}
	if len(response) < 1 {
		return nil, ErrNoCertificatesFound
	}

	var ctCertificates []*CtCertificate
	for _, searchResponse := range response {
		ctCertificate, err := c.fetchCertificate(searchResponse)
		if err != nil {
			return nil, err
		}
		ctCertificates = append(ctCertificates, ctCertificate)
	}
	return ctCertificates, nil
}
