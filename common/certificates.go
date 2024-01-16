package common

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"

	"github.com/google/certificate-transparency-go/x509"
)

// DecodePEMCertificate decodes a PEM encoded x509 certificate.
func DecodePEMCertificate(pemData []byte) (*x509.Certificate, error) {
	pemDecoded, _ := pem.Decode(pemData)
	if pemDecoded == nil {
		return nil, errors.New("no pem block found in response")
	}
	if pemDecoded.Type != "CERTIFICATE" || len(pemDecoded.Headers) != 0 {
		return nil, errors.New("no certificate in pem block")
	}
	certificate, err := x509.ParseCertificate(pemDecoded.Bytes)
	if err != nil {
		return nil, err
	}
	return certificate, nil
}

// EncodePEMCertificate encodes a x509 certificate in PEM format.
func EncodePEMCertificate(cert *x509.Certificate) []byte {
	block := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	}
	return pem.EncodeToMemory(block)
}

// CompareCertificates compares if two certificates are equal.
// In addition, the function returns true if certificate is a pre-certificate (certificate transparency)
// and expected is its matching full certificate.
func CompareCertificates(expected *x509.Certificate, certificate *x509.Certificate) (bool, error) {
	if expected == nil || certificate == nil {
		return false, nil
	}
	if certificate.IsPrecertificate() {
		expectedPreCert, err := x509.RemoveSCTList(expected.RawTBSCertificate)
		if err != nil {
			return false, err
		}
		checkPreCert, err := x509.RemoveCTPoison(certificate.RawTBSCertificate)
		if err != nil {
			return false, err
		}
		return bytes.Equal(checkPreCert, expectedPreCert), nil
	}
	return expected.Equal(certificate), nil
}

// Fingerprint returns the SHA256 fingerprint of the certificate.
func Fingerprint(cert *x509.Certificate) [32]byte {
	return sha256.Sum256(cert.Raw)
}

// FingerprintHex returns the SHA256 fingerprint encoded in hex of the certificate.
func FingerprintHex(cert *x509.Certificate) string {
	fingerprint := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(fingerprint[:])
}
