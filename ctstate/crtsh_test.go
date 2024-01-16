package ctstate_test

import (
	"ktauditingserver/ctstate"
	"testing"
)

func TestGetEpochMock(t *testing.T) {
	client, server := ctstate.GetMockCrtShClient(1676, 1, "keytransparency.ch")
	defer server.Close()
	response, err := client.CertificatesForEpoch(1676)
	if err != nil {
		t.Fatal(err)
	}
	if len(response) != 2 {
		t.Fatalf("should return one ct certificate")
	}
	if response[0].Certificate.SerialNumber.String() != "45552953846893728330752134383564951486" {
		t.Fatalf("wrong certificate found")
	}
}
