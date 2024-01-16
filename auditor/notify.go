package auditor

import (
	"encoding/json"
	"fmt"
	"ktauditingserver/common"

	"github.com/google/certificate-transparency-go/x509util"
)

// Notifier is used to notify that the monitor detected
// a non-matching certificate.
type Notifier interface {
	Notify(state *State, err error) error
}

// Notifiers defines a slice of notifiers.
type Notifiers []Notifier

// Notify calls Notify on each Notifier in the slice and returns the latest error if any.
func (n Notifiers) Notify(state *State, err error) (errToReport error) {
	for _, notifier := range n {
		if err := notifier.Notify(state, err); err != nil {
			errToReport = err
		}
	}
	return errToReport
}

// CreateNotifiers creates a slice of Notifier with type Notifiers.
func CreateNotifiers(notifier ...Notifier) Notifiers {
	return Notifiers(notifier)
}

// MailNotifier is used to notify via an email that the monitor detected
// a non-matching certificate.
type MailNotifier struct {
	MailConfig *common.MailConfig
	To         string
}

// Notify formats and sends an e-mail about the error to the e-mail address
// stored in MailNotifier.
func (m *MailNotifier) Notify(state *State, err error) error {
	subject := "[ktauditor] Malicious Activity Detected"
	var content string
	switch e := err.(type) {
	case *ErrNonMatchingCertificate:
		epochResponse, err := json.Marshal(state.Epoch)
		if err != nil {
			return err
		}
		content = fmt.Sprintf("Certificate does not match with epoch %d.\n\nExpected KT Info:\n%s\n\nCertificate:\n%s\n",
			state.EpochID,
			epochResponse,
			x509util.CertificateToString(e.Malicious))
	case *ErrInvalidEpoch:
		epochResponse, err := json.Marshal(state.Epoch)
		if err != nil {
			return err
		}
		content = fmt.Sprintf("The key transparency api returned an invalid epoch for epoch id %d.\n\nKT Info:\n%s\nError: %s\n",
			state.EpochID,
			epochResponse,
			e.Err)
	case *ErrIssuerTimeMismatch:
		content = fmt.Sprintf("Certificate time is not within 24h of the issuer time for epoch id %d.\nNot before: %d \nIssuer time %d\n\nCertificate:\n%s\n",
			state.EpochID,
			e.NotBefore,
			e.IssuerTime,
			x509util.CertificateToString(e.Certificate))
	case *ErrEpochTooFarApart:
		content = fmt.Sprintf("Consecutive epochs are more than 72h apart.\nPrevious epoch :%d\nCurrent epoch: %d.",
			e.LastEpochTime,
			e.EpochTime,
		)
	case *ErrPreviousEpochNoCertificate:
		content = fmt.Sprintf("Created epoch %d but did not find certificate in certificate transparency for epoch %d.",
			state.EpochID,
			state.EpochID-1,
		)
	case *ErrTreeVerificationFailed:
		content = fmt.Sprintf("Failed to verify tree for epoch %d.\nError: %v",
			e.EpochID,
			e.Err,
		)
	case *ErrTreeVerificationHashComparisonFailed:
		content = fmt.Sprintf("Failed to match computed tree hash with epoch tree hash in epoch %d.\nComputed tre hash: %s\nEpoch tree hash: %s",
			e.EpochID,
			e.Hash,
			e.ExpectedHash,
		)
	case *ErrNoNewEpochRegistered:
		content = fmt.Sprintf("No new epoch found for more than 72h, latest epoch: %d.",
			e.LatestEpoch,
		)
	default:
		content = fmt.Sprintf("Error in handling certificate: %v\n", err)
	}
	return m.MailConfig.SendEmail(m.To, subject, content)
}

// NoOpNotifier is a Notifier that does nothing.
type NoOpNotifier struct{}

// Notify performs no operation in this case.
func (m *NoOpNotifier) Notify(_ *State, _ error) error {
	return nil
}
