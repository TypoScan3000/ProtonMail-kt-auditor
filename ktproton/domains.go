package ktproton

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
)

const ktDomainPattern = `([A-z]+.[A-z]+)`

var ktDomainCT = regexp.MustCompile(`epoch.(\d+).(\d).` + ktDomainPattern)
var ktDomainCTFull = regexp.MustCompile(`([0-9a-fA-F]{32}).([0-9a-fA-F]{32}).(\d+).(\d+).(\d).` + ktDomainPattern)

var (
	// ErrInvalidDomain is an error for invalid domains.
	ErrInvalidDomain = errors.New("invalid proton key-transparency domain")
)

// KtDomain represents a kt domain
// e.g. 501.1.keytransparency.ch.
type KtDomain struct {
	EpochID      int
	Version      int
	KtBaseDomain string
}

// KtDomainFull represents a full kt domain
// which is located in the alternative name extension of a certificate.
// e.g. a7..84.e1..03.1691888383.321.1.keytransparency.ch.
type KtDomainFull struct {
	KtDomain
	ChainHash []byte
	IssueTime int64
}

// ParseKtDomain parses a kt domain.
// Additionally checks that the domain includes expectedKtBaseDomain if expectedKtBaseDomain is not "".
// If the check fails an error is returned.
func ParseKtDomain(domain string, expectedKtBaseDomain string) (ktDomain *KtDomain, err error) {
	match := ktDomainCT.FindStringSubmatch(domain)
	if len(match) != 4 {
		return nil, ErrInvalidDomain
	}
	ktDomain = &KtDomain{}
	ktDomain.EpochID, err = strconv.Atoi(match[1])
	if err != nil {
		return nil, ErrInvalidDomain
	}
	ktDomain.Version, err = strconv.Atoi(match[2])
	if err != nil {
		return nil, ErrInvalidDomain
	}
	if expectedKtBaseDomain != "" && match[3] != expectedKtBaseDomain {
		return nil, ErrInvalidDomain
	}
	ktDomain.KtBaseDomain = match[3]
	return ktDomain, nil
}

// ParseKtDomainFull parses a full kt domain.
// Additionally, checks that the domain includes expectedKtBaseDomain if expectedKtBaseDomain is not "".
// Further, checks that the domain includes expectedVersion if expectedVersion is not nil.
// If a check fails an error is returned.
func ParseKtDomainFull(fullDomain string, expectedKtBaseDomain string, expectedVersion *int) (ktDomainFull *KtDomainFull, err error) {
	match := ktDomainCTFull.FindStringSubmatch(fullDomain)
	if len(match) != 7 {
		return nil, ErrInvalidDomain
	}
	var ktDomain KtDomain
	ktDomain.EpochID, err = strconv.Atoi(match[4])
	if err != nil {
		return nil, ErrInvalidDomain
	}
	ktDomain.Version, err = strconv.Atoi(match[5])
	if err != nil {
		return nil, ErrInvalidDomain
	}
	if expectedKtBaseDomain != "" && match[6] != expectedKtBaseDomain {
		return nil, ErrInvalidDomain
	}
	if expectedVersion != nil && ktDomain.Version != *expectedVersion {
		return nil, ErrInvalidDomain
	}
	ktDomain.KtBaseDomain = match[6]
	ktDomainFull = &KtDomainFull{
		KtDomain: ktDomain,
	}
	firstHalf, err := hex.DecodeString(match[1])
	if err != nil || len(firstHalf) != 16 {
		return nil, ErrInvalidDomain
	}
	secondHalf, err := hex.DecodeString(match[2])
	if err != nil || len(secondHalf) != 16 {
		return nil, ErrInvalidDomain
	}
	firstHalf = append(firstHalf, secondHalf...)
	ktDomainFull.ChainHash = firstHalf
	ktDomainFull.IssueTime, err = strconv.ParseInt(match[3], 10, 64)
	if err != nil {
		return nil, ErrInvalidDomain
	}
	return ktDomainFull, nil
}

// String returns the string representation of the kt domain.
func (d *KtDomain) String() string {
	return fmt.Sprintf("epoch.%d.%d.%v", d.EpochID, d.Version, d.KtBaseDomain)
}

// String returns the string representation of the full kt domain.
func (d *KtDomainFull) String() string {
	hexFirstHalf := hex.EncodeToString(d.ChainHash[:16])
	hexSecondHalf := hex.EncodeToString(d.ChainHash[16:])
	return fmt.Sprintf(
		"%s.%s.%v.%d.%d.%s",
		hexFirstHalf,
		hexSecondHalf,
		d.IssueTime,
		d.EpochID,
		d.Version,
		d.KtBaseDomain,
	)
}

// MatchWith checks if the full domain matches the small kt domain.
func (d *KtDomainFull) MatchWith(ktDomain *KtDomain) bool {
	if d == nil || ktDomain == nil {
		return false
	}
	return *ktDomain == d.KtDomain
}

// KtDomain returns the expected kt domain derived from the response.
func (e *EpochResponse) KtDomain(version int) *KtDomain {
	return &KtDomain{
		EpochID:      e.EpochID,
		Version:      version,
		KtBaseDomain: e.Domain,
	}
}

// KtDomainFull returns the expected kt full domain derived from the response.
func (e *EpochResponse) KtDomainFull(version int) (*KtDomainFull, error) {
	chainHash, err := hex.DecodeString(e.ChainHash)
	if err != nil {
		return nil, err
	}
	return &KtDomainFull{
		KtDomain: KtDomain{
			EpochID:      e.EpochID,
			Version:      version,
			KtBaseDomain: e.Domain,
		},
		ChainHash: chainHash,
		IssueTime: e.CertificateTime,
	}, nil
}
