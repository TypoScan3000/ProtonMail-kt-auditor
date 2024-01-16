package ktproton

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"ktauditingserver/common"
	"strings"
	"time"

	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/certificate-transparency-go/x509util"
)

// FindKTDomains searches the certificate for both key transparency (kt) domains.
// The small domain is parsed subject common name while the full kt domain is parsed from the
// subject alternative name extension. The function checks if the small domain matches the full domain,
// and also ensures that the domains contain the expectedVersion and expectedKtDomain.
// If one of these checks fail an error is returned.
func FindKTDomains(certificate *x509.Certificate, expectedVersion int, expectedKtDomain string) (ktDomain *KtDomain, ktDomainFull *KtDomainFull, err error) {
	ktDomain, err = ParseKtDomain(certificate.Subject.CommonName, expectedKtDomain)
	if err != nil {
		return nil, nil, err
	}
	for _, alternativeSubject := range certificate.DNSNames {
		ktDomainFullParsed, err := ParseKtDomainFull(alternativeSubject, expectedKtDomain, &expectedVersion)
		if err != nil {
			continue
		}
		if ktDomainFullParsed.MatchWith(ktDomain) {
			if ktDomainFull != nil {
				return nil, nil, fmt.Errorf("multiple matching full domains found")
			}
			ktDomainFull = ktDomainFullParsed
		}
	}
	if ktDomainFull == nil {
		return nil, nil, fmt.Errorf("no matching full domain found")
	}
	return ktDomain, ktDomainFull, nil
}

// EpochCertificate return the kt certificate from the proton kt api response.
func (e *EpochResponse) EpochCertificate() (*x509.Certificate, error) {
	splitChain := strings.SplitN(e.Certificate, pemEndCertificate, 2)
	if len(splitChain) < 2 {
		return nil, fmt.Errorf("no epoch certificate found in chain")
	}
	return common.DecodePEMCertificate([]byte(splitChain[0] + pemEndCertificate))
}

// ValidateEpoch epoch checks:
// - that the response matches the expected epoch.
// - that the base domain matches the expected kt base domain.
// - that the hash of previous epoch matches the included previous chain hash (if not nil).
// - that the chain hash is computed correctly
// - that the included certificate matches the values in the response with its kt domains.
// - that included certificate chain is valid.
// - that the certificate time is within 24 hours of issuer time in the kt domain.
func (e *EpochResponse) ValidateEpoch(
	expectedEpoch int,
	expectedVersion int,
	expectedBaseDomain string,
	expectedPreviousEpochHash []byte,
) (*x509.Certificate, error) {
	// Extract full kt domain from certificate
	if e.EpochID != expectedEpoch {
		return nil, fmt.Errorf("epoch response has unexpected epoch id %d", e.EpochID)
	}

	if e.Domain != expectedBaseDomain {
		return nil, fmt.Errorf("epoch response contains an unexpected kt domain %s", e.Domain)
	}

	previousHash, err := hex.DecodeString(e.PrevChainHash)
	if err != nil {
		return nil, err
	}
	treeHash, err := hex.DecodeString(e.TreeHash)
	if err != nil {
		return nil, err
	}
	currentHash, err := hex.DecodeString(e.ChainHash)
	if err != nil {
		return nil, err
	}

	if expectedPreviousEpochHash != nil && !bytes.Equal(expectedPreviousEpochHash, previousHash) {
		return nil, fmt.Errorf("epoch response contains an unexpected previous chain hash %s", e.PrevChainHash)
	}

	if !checkChain(previousHash, treeHash, currentHash) {
		return nil, fmt.Errorf("epoch response contains an unexpected chain hash %s", e.ChainHash)
	}

	protonEpochCertificate, err := e.EpochCertificate()
	if err != nil {
		return nil, err
	}

	// Verify that the included certificate matches the values in the response
	_, fullDomain, err := FindKTDomains(protonEpochCertificate, expectedVersion, expectedBaseDomain)
	if err != nil {
		return nil, err
	}
	responseFullDomain, err := e.KtDomainFull(fullDomain.Version)
	if err != nil {
		return nil, err
	}

	if fullDomain.String() != responseFullDomain.String() {
		return nil, fmt.Errorf("epoch response certificate kt domain does not match response, got: %s, want: %s",
			fullDomain.String(),
			responseFullDomain.String(),
		)
	}

	// Verify certificate chain.
	rootCerts, err := RootCertsForIssuer(e.CertificateIssuer)
	if err != nil {
		return nil, err
	}
	rootCertPool := x509util.NewPEMCertPool()
	for _, pemCertificate := range rootCerts {
		if ok := rootCertPool.AppendCertsFromPEM([]byte(pemCertificate)); !ok {
			return nil, fmt.Errorf("failed to parse root certificate")
		}
	}
	protonCertChain := x509util.NewPEMCertPool()
	if ok := protonCertChain.AppendCertsFromPEM([]byte(e.Certificate)); !ok {
		return nil, fmt.Errorf("epoch response contains an unexpected kt domain %s", e.Domain)
	}
	opts := x509.VerifyOptions{
		CurrentTime:   time.Unix(fullDomain.IssueTime, 0),
		Roots:         rootCertPool.CertPool(),
		Intermediates: protonCertChain.CertPool(),
		DNSName:       fullDomain.KtDomain.String(),
	}
	if _, err := protonEpochCertificate.Verify(opts); err != nil {
		return nil, fmt.Errorf("chain verification failed: %v", err)
	}

	// Check certificate time within 24 h of issuer time in the domain
	if !CheckIssuerTimeWithCertificate(fullDomain.IssueTime, protonEpochCertificate.NotBefore) {
		return nil, fmt.Errorf("certificate not_before time %d is more than 24h apart from issuer time %d",
			protonEpochCertificate.NotBefore.Unix(),
			fullDomain.IssueTime,
		)
	}
	return protonEpochCertificate, nil
}

// CheckIssuerTimeWithCertificate checks notBefore is within 24h+/- issueTimeUnix.
func CheckIssuerTimeWithCertificate(issueTimeUnix int64, notBefore time.Time) bool {
	issueTime := time.Unix(issueTimeUnix, 0)
	diff := notBefore.Sub(issueTime)
	maxDiff, _ := time.ParseDuration("24h")
	return diff.Abs() <= maxDiff
}

func checkChain(previousChainHash []byte, treeHash []byte, currentChainHash []byte) bool {
	h := sha256.New()
	h.Write(previousChainHash)
	h.Write(treeHash)
	return bytes.Equal(h.Sum(nil), currentChainHash)
}
