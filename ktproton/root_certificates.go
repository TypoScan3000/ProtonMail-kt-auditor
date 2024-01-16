package ktproton

import (
	_ "embed"
	"fmt"
)

const pemEndCertificate = `-----END CERTIFICATE-----`

var (
	//go:embed root_certificates/isrgrootx1.pem
	isrgRootX1 string
	//go:embed root_certificates/isrg-root-x1-cross-signed.pem
	isrgRootX1CrossSigned string
	//go:embed root_certificates/isrg-root-x2.pem
	isrgRootX2 string
	//go:embed root_certificates/isrg-root-x2-cross-signed.pem
	isrgRootX2CrossSigned string
	//go:embed root_certificates/ZeroSSL_USERTrust.pem
	userTrust string
	//go:embed root_certificates/ZeroSSL_USERTrust_crossSigned.pem
	userTrustCrossSigned string
)

var letsEncryptCerts = []string{
	// ISRGRootX1:
	isrgRootX1,
	// ISRGRootX1_crossSigned:
	isrgRootX1CrossSigned,
	// ISRGRootX2:
	isrgRootX2,
	// ISRGRootX2_crossSigned
	isrgRootX2CrossSigned,
}

var zeroSSLCerts = []string{
	// USERTrust:
	userTrust,
	// USERTrust_crossSigned:
	userTrustCrossSigned,
}

// RootCertsForIssuer returns the root certificates for the CT issuer.
func RootCertsForIssuer(certificateIssuer int) ([]string, error) {
	switch certificateIssuer {
	case CILetsEncrypt:
		return letsEncryptCerts, nil
	case CIZeroSSL:
		return zeroSSLCerts, nil
	}
	return nil, fmt.Errorf("certificate issuer with id %d not found ", certificateIssuer)
}
