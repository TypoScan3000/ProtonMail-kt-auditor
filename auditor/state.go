package auditor

import (
	"errors"
	"fmt"
	"ktauditingserver/common"
	"ktauditingserver/ktproton"
	"time"

	"github.com/google/certificate-transparency-go/x509"
)

const (
	// StateErrorTypeInvalidEpoch error constant.
	StateErrorTypeInvalidEpoch string = "EPOCH_INVALID"
	// StateErrorTypeInvalidCtCertificate error constant.
	StateErrorTypeInvalidCtCertificate string = "MALICIOUS_CERT"
	// StateErrorIssuerTimeMismatch error constant.
	StateErrorIssuerTimeMismatch string = "ISSUER_TIME_CERT"
	// StateErrorEpochIsLate error constant.
	StateErrorEpochIsLate string = "LATE_EPOCH"
	// Unknown error constant.
	Unknown string = "OTHER"
)

// State represents a kt monitor state for a given key transparency epoch.
// It records data from the key transparency api, ct logs, and whether the monitor
// has verified the included data. On receiving new data from either endpoint, the monitor fetches
// the state is fetched, compared against the data, and updated accordingly.
type State struct {
	EpochID                int                    `json:"EpochID"`
	Epoch                  ktproton.EpochResponse `json:"EpochResponse"`
	CtCertificates         []string               `json:"CtCertificates"`
	UnverifiedCertificates []string               `json:"UnverifiedCertificates"`
	Verified               bool                   `json:"Verified"`
	VerifyTime             int64                  `json:"VerifyTime"`
	TreeVerified           bool                   `json:"TreeVerified"`
	TreeVerifyTime         int64                  `json:"TreeVerifyTime"`
	Errors                 []StateError           `json:"Errors"`
	KtBaseDomain           string                 `json:"KtBaseDomain"`
	KtVersion              int                    `json:"KtVersion"`
	FirstVerifiedEpoch     bool                   `json:"FirstVerifiedEpoch"`

	epochCertificate *x509.Certificate
}

// NewState creates an initial kt monitor state for the given epoch.
func NewState(expectedEpochID int, rootDomain string, ktVersion int, response *ktproton.EpochResponse) *State {
	return &State{
		EpochID:      expectedEpochID,
		KtBaseDomain: rootDomain,
		KtVersion:    ktVersion,
		Epoch:        *response,
	}
}

// StateError stores a verification failure for a given epoch recorded by the auditor.
type StateError struct {
	ErrorType string `json:"ErrorType"`
	Message   string `json:"Message"`
	goError   error
}

// NewStateError creates a new state error from a go error.
func NewStateError(err error) StateError {
	errorType := Unknown
	switch err.(type) {
	case *ErrInvalidEpoch:
		errorType = StateErrorTypeInvalidEpoch
	case *ErrNonMatchingCertificate:
		errorType = StateErrorTypeInvalidCtCertificate
	case *ErrIssuerTimeMismatch:
		errorType = StateErrorIssuerTimeMismatch
	case *ErrEpochTooFarApart:
		errorType = StateErrorEpochIsLate
	}
	return StateError{
		ErrorType: errorType,
		Message:   err.Error(),
		goError:   err,
	}
}

// CheckEpochOptions type stores the optional arguments for the
// CheckEpochStateAndUpdate functions.
type CheckEpochOptions struct {
	PreviousHash  []byte
	CheckTimeUnix int64
}

func (o *CheckEpochOptions) unixTime() int64 {
	if o.CheckTimeUnix == 0 {
		return time.Now().Unix()
	}
	return o.CheckTimeUnix
}

// CheckEpochStateAndUpdate checks if the epoch data returned from the Proton Api is
// valid an conforms with the state.
// Additional checks that all ct certificates stored as unverified in the state conform with the state,
// with AppendAndValidateObservedCert.
// Returns ErrInvalidEpoch if the state is invalid.
// Returns:
// - ErrInvalidEpoch if the epoch response is invalid.
// - ErrNonMatchingCertificate if the certificate does not match with the epoch state.
// - ErrIssuerTimeMismatch if the certificate's not-before time is not within 24h of the epoch issuer time.
// - error if it fails to validate.
func (state *State) CheckEpochStateAndUpdate(params *CheckEpochOptions) (err error) {
	checkTime := params.unixTime()

	state.VerifyTime = checkTime
	state.Verified = true

	epochState := &state.Epoch
	// Check that the response represents a valid epoch.
	state.epochCertificate, err = epochState.ValidateEpoch(
		state.EpochID,
		state.KtVersion,
		state.KtBaseDomain,
		params.PreviousHash,
	)
	if err != nil {
		err = &ErrInvalidEpoch{
			Epoch: epochState,
			Err:   err,
		}
		state.Errors = append(state.Errors, NewStateError(err))
		return err
	}
	if len(state.UnverifiedCertificates) < 1 {
		err = &ErrInvalidEpoch{
			Epoch: epochState,
			Err:   fmt.Errorf("no ct certificate associated with the state"),
		}
		state.Errors = append(state.Errors, NewStateError(err))
	}
	return state.validateUnverifiedCertificates()
}

// validateUnverifiedCertificates checks that all ct certificates stored as unverified in the state conform with the state,
// with AppendAndValidateObservedCert.
func (state *State) validateUnverifiedCertificates() (err error) {
	unverifiedCerts := state.UnverifiedCertificates
	state.UnverifiedCertificates = nil
	for _, unverifiedCert := range unverifiedCerts {
		certToVerify, parseErr := common.DecodePEMCertificate([]byte(unverifiedCert))
		if parseErr != nil {
			state.Errors = append(state.Errors, NewStateError(err))
			state.CtCertificates = append(state.CtCertificates, unverifiedCert)
			continue
		}
		validationErr := state.AppendAndValidateObservedCert(certToVerify)
		if validationErr != nil {
			err = validationErr
		}
	}
	return err
}

// AppendAndValidateObservedCert appends a newly observed ct certificate to the state and
// validates it. Returns:
// - ErrNonMatchingCertificate if the certificate does not match with the epoch state.
// - ErrIssuerTimeMismatch if the certificate's not-before time is not within 24h of the epoch issuer time.
// - error if it fails to validate.s.
func (state *State) AppendAndValidateObservedCert(certificate *x509.Certificate) (err error) {
	if !state.Verified {
		return fmt.Errorf("state is not verified")
	}
	if state.epochCertificate == nil {
		epochResponse := &state.Epoch
		state.epochCertificate, err = epochResponse.EpochCertificate()
		if err != nil {
			return err
		}
	}

	state.CtCertificates = append(state.CtCertificates, string(common.EncodePEMCertificate(certificate)))

	same, _ := common.CompareCertificates(state.epochCertificate, certificate)
	if !same {
		_, fullDomain, err := ktproton.FindKTDomains(certificate, state.KtVersion, state.KtBaseDomain)
		if err != nil {
			err = &ErrNonMatchingCertificate{
				StateID:   len(state.CtCertificates),
				Expected:  state.epochCertificate,
				Malicious: certificate,
			}
			state.Errors = append(state.Errors, NewStateError(err))
			return err
		}
		epochResponse := &state.Epoch
		expectedFullDomain, err := epochResponse.KtDomainFull(state.KtVersion)
		if err != nil {
			return err
		}
		if fullDomain.String() != expectedFullDomain.String() {
			err = &ErrNonMatchingCertificate{
				StateID:   len(state.CtCertificates),
				Expected:  state.epochCertificate,
				Malicious: certificate,
			}
			state.Errors = append(state.Errors, NewStateError(err))
			return err
		}
		if !ktproton.CheckIssuerTimeWithCertificate(fullDomain.IssueTime, certificate.NotBefore) {
			err = &ErrIssuerTimeMismatch{
				IssuerTime:  fullDomain.IssueTime,
				NotBefore:   certificate.NotBefore.Unix(),
				Certificate: certificate,
			}
			state.Errors = append(state.Errors, NewStateError(err))
			return err
		}
	}

	return nil
}

// AppendCert appends a newly observed ct certificate to the state but does not verify it.
func (state *State) AppendCert(certificate *x509.Certificate) (err error) {
	if state.Verified {
		return errors.New("cannot append certificate to verified state without verification")
	}
	pemEncodedCertificate := string(common.EncodePEMCertificate(certificate))
	state.UnverifiedCertificates = append(state.UnverifiedCertificates, pemEncodedCertificate)
	return nil
}
