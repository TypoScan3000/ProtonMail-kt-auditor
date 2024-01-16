package auditor_test

import (
	"ktauditingserver/auditor"
	"ktauditingserver/common"
	"ktauditingserver/ctstate"
	"ktauditingserver/ktproton"
	"testing"
)

const testFailCertificate = `-----BEGIN CERTIFICATE-----
MIIFgDCCBGigAwIBAgISAxr2xVJMfcNhSb6rgrj3+CL1MA0GCSqGSIb3DQEBCwUA
MDIxCzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1MZXQncyBFbmNyeXB0MQswCQYDVQQD
EwJSMzAeFw0yMzA5MTIxMjA3MjVaFw0yMzEyMTExMjA3MjRaMCkxJzAlBgNVBAMT
HmVwb2NoLjUwMS4xLmtleXRyYW5zcGFyZW5jeS5jaDCCAiIwDQYJKoZIhvcNAQEB
BQADggIPADCCAgoCggIBAKt1dr4T6fYBqDRefid2rwd/bVnVF46LWMC7LAURFpha
nqLMenm+tcDP3/mF6gRovEtHz8eArt6L/Jr9VEb5EQKoWO4IK9glK57iXdrnPY/I
1NidvA8jaxRFs1jnsPBDkOcVUALFykRv/Mbq8p/IJhanhHOmd9/UhMC2pkiBG1a0
CuPd8IlgYcbDkmHRSahG4pkNzeuuFl5bUAvqG9XeltVkBbF/DtJLGxm65LB7ZXMc
CZBnbU86wDLe0HWMUvqhPqRgONqTN1YbkwzOuPPA/KQo4csWWsAmTyh1auPr2xfr
F9ndcOrd7aEfYxw4U0re79aP0SWBij4w0PPKindJMEyLs489k1Td6GzMgY7+0l84
U1YKdt8V2eFLOZ3qhlHqEP3UonjRrjhKfb2TS9vQkCFdBhVnM047eiW2+uv6Y53/
c3CnpB/QqiukhgIocfHP6xtxAgYv03oSCPaCUawobxyPNjW+GQG0wHKPz/0wWNNN
YIQctxrOpZwMJxgJMdZe/7rUbQx80PorzaxMFr2JMF/6+tcI0BOTWZr76BhMCWgz
7uTRLKzJh3/tm7Z81qvgb6b5ok17D1TOkhKz2xIW4iyKH9ZJOvejbj/0vbIRBnZb
kMr4uxpzjSp4K/5mum8HBw5yJNKKGXCSerDmlDRoYH3cMth3V2ZDtzsUejZVqmuD
AgMBAAGjggGXMIIBkzAOBgNVHQ8BAf8EBAMCBaAwHQYDVR0lBBYwFAYIKwYBBQUH
AwEGCCsGAQUFBwMCMAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFP5IsbMF/X2BvjeN
J5jVnoAWmO5xMB8GA1UdIwQYMBaAFBQusxe3WFbLrlAJQOYfr52LFMLGMFUGCCsG
AQUFBwEBBEkwRzAhBggrBgEFBQcwAYYVaHR0cDovL3IzLm8ubGVuY3Iub3JnMCIG
CCsGAQUFBzAChhZodHRwOi8vcjMuaS5sZW5jci5vcmcvMIGSBgNVHREEgYowgYeC
ZWU1NzY3MWMwYTNiYjg3NDAyNmEyMDVhZDFjM2UyN2JkLjJjM2NkMGIwYzdkNjhl
NTFlMzQwNTA1NmFhMThmOWNiLjE2OTQ1MjQwMjguNTAxLjEua2V5dHJhbnNwYXJl
bmN5LmNogh5lcG9jaC41MDEuMS5rZXl0cmFuc3BhcmVuY3kuY2gwEwYDVR0gBAww
CjAIBgZngQwBAgEwEwYKKwYBBAHWeQIEAwEB/wQCBQAwDQYJKoZIhvcNAQELBQAD
ggEBAJxuYQwA3/P/xF/t2PaoZuL5OCE3qRTX75CerHmmE8fDlMvYFA9GBi3WrbQF
Iv5WyxdCvLiNhadPE4Xl4iaAHYw7ebdA/yZsrYtr4xiPj2q4hPkH1vh/yNoQWwW5
wAoxiSJFE8yk/jTOxh9Fc8q7fhWyF6DLBl82hVR6n8M1ScItulnV6TlO5HNF/ivx
BioDgokveV1hYZ37TFS5cpgWbz+sj88gs3/R1Hg/Qx+bjKH8jmpFD7GH3IYbLKJ+
7AOttxDEfxVWxfTCKN5Zne3MtAxRazE0SEXJTRSvua/5dDwfXzUITB5LWZW8IPHa
SYFdGMeMpCeB1ERM+h0rOYpiOqY=
-----END CERTIFICATE-----`

var testEpochResponse *ktproton.EpochResponse
var testCertificates []*ctstate.CtCertificate

func init() {
	const epochID = 500
	protonAPI, server := ktproton.GetMockClient()
	defer server.Close()
	crtShAPI, serverCrtSh := ctstate.GetMockCrtShClient(epochID, 1, "keytransparency.ch")
	defer serverCrtSh.Close()

	testEpochResponse, _ = protonAPI.GetEpoch(epochID)
	testCertificates, _ = crtShAPI.CertificatesForEpoch(epochID)
}

func TestStateUpdateCycle(t *testing.T) {
	state := auditor.NewState(500, "keytransparency.ch", 1, testEpochResponse)
	opts := &auditor.CheckEpochOptions{}
	if err := state.AppendCert(testCertificates[0].Certificate); err != nil {
		t.Fatal(err)
	}
	err := state.CheckEpochStateAndUpdate(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Verified {
		t.Fatalf("state should be verified")
	}
	err = state.AppendAndValidateObservedCert(testCertificates[1].Certificate)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.CtCertificates) != 2 {
		t.Fatalf("should have two certificates")
	}
	if len(state.Errors) != 0 {
		t.Fatalf("should have no erros")
	}
}

func TestStateUpdateFailCertificate(t *testing.T) {
	state := auditor.NewState(500, "keytransparency.ch", 1, testEpochResponse)
	opts := &auditor.CheckEpochOptions{}
	failCert, err := common.DecodePEMCertificate([]byte(testFailCertificate))
	if err != nil {
		t.Fatal(err)
	}
	if err := state.AppendCert(failCert); err != nil {
		t.Fatal(err)
	}
	if err = state.CheckEpochStateAndUpdate(opts); err == nil {
		t.Fatalf("should have an error")
	}
	if !state.Verified {
		t.Fatalf("state should be verified")
	}
	if len(state.CtCertificates) != 1 {
		t.Fatalf("should have one certificate")
	}
	if len(state.Errors) != 1 {
		t.Fatalf("should have one error")
	}
}
