// Package auditor provides the key transparency auditor functions.
package auditor

import (
	"errors"
	"fmt"
	"ktauditingserver/ktproton"

	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/certificate-transparency-go/x509util"
)

var (
	// ErrNoKtDomainFound is returned if no matching key transparency domain
	// was found within a certificate.
	ErrNoKtDomainFound = errors.New("no kt domain found")
)

// ErrInvalidEpoch defines an error for epoch verification failures.
type ErrInvalidEpoch struct {
	Epoch *ktproton.EpochResponse
	Err   error
}

func (m *ErrInvalidEpoch) Error() string {
	return fmt.Sprintf("epoch validation for %d failed: %v",
		m.Epoch.EpochID,
		m.Err,
	)
}

// ErrNonMatchingCertificate defines an error for non-matching observed
// key transparency certificates.
type ErrNonMatchingCertificate struct {
	StateID   int
	Expected  *x509.Certificate
	Malicious *x509.Certificate
}

func (m *ErrNonMatchingCertificate) Error() string {
	if m.Malicious == nil {
		return fmt.Sprintf("non matching certificate found (id: %d): certificate not extractable", m.StateID)
	}
	return fmt.Sprintf("non matching certificate found (id: %d): %s",
		m.StateID,
		x509util.CertificateToString(m.Malicious),
	)
}

// ErrIssuerTimeMismatch defines an error for failures with
// the issuer time in the key transparency certificate.
type ErrIssuerTimeMismatch struct {
	IssuerTime  int64
	NotBefore   int64
	Certificate *x509.Certificate
}

func (m *ErrIssuerTimeMismatch) Error() string {
	return fmt.Sprintf("certificate not before time %d is not within 24h of issuer time %d",
		m.NotBefore,
		m.IssuerTime,
	)
}

// ErrEpochTooFarApart defines an error for failures where
// consecutive epochs are too far apart.
type ErrEpochTooFarApart struct {
	LastEpochTime int64
	EpochTime     int64
}

func (m *ErrEpochTooFarApart) Error() string {
	return fmt.Sprintf("consecutive epochs are more than 72h apart: previous epoch %d: current epoch %d",
		m.LastEpochTime,
		m.EpochTime,
	)
}

// ErrPreviousEpochNoCertificate is thrown if an epoch state is missing a ct certificate.
type ErrPreviousEpochNoCertificate struct {
	PreviousEpoch int
}

func (m *ErrPreviousEpochNoCertificate) Error() string {
	return fmt.Sprintf("the previous epoch with id %d does not include a ct certificate",
		m.PreviousEpoch,
	)
}

// ErrNoNewEpochRegistered defines an error for failures where
// the latest observed epoch is too old.
type ErrNoNewEpochRegistered struct {
	LatestEpoch int
}

func (m *ErrNoNewEpochRegistered) Error() string {
	return fmt.Sprintf("latest epoch with id %d is older than 72h",
		m.LatestEpoch,
	)
}

// ErrTreeVerificationFailed defines an error, which indicates that
// a key transparency tree verification failed.
type ErrTreeVerificationFailed struct {
	EpochID  int
	TreePath string
	Err      error
}

func (m *ErrTreeVerificationFailed) Error() string {
	return fmt.Sprintf("tree verification failed for epoch %d stored in %s: %v",
		m.EpochID,
		m.TreePath,
		m.Err,
	)
}

// ErrTreeVerificationHashComparisonFailed reports an error for
// hash comparison failures of constructed trees and the auditor state.
type ErrTreeVerificationHashComparisonFailed struct {
	EpochID      int
	ExpectedHash string
	Hash         string
}

func (m *ErrTreeVerificationHashComparisonFailed) Error() string {
	return fmt.Sprintf("tree hash of epoch %d does not match: got: %s: expected: %s",
		m.EpochID,
		m.Hash,
		m.ExpectedHash,
	)
}
