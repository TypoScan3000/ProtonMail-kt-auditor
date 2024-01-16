// Package ctstate offers logic to interact with the certificate transparency state.
package ctstate

import (
	"github.com/google/certificate-transparency-go/x509"
)

// Origin type represents a ct monitor name where a certificate originates.
type Origin string

const (
	// CrtSh defines the crt.sh origin.
	CrtSh Origin = "crt.sh"
	// Certspotter defines the certspotter ct monitor origin .
	Certspotter Origin = "certspotter"
)

// CtCertificate represents a certificate that was observed by a ct monitor.
type CtCertificate struct {
	Origin      Origin
	Certificate *x509.Certificate
}
