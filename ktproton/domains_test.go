package ktproton_test

import (
	"bytes"
	"encoding/hex"
	"ktauditingserver/ktproton"
	"testing"
)

const smallTestURL = `epoch.1676.0.keytransparency.ch`
const fullTestURL = `a78f116c473f70399a9ec6bae84f2f84.e152ba803dd34b231ad9ccd389003f03.1691888383.321.1.keytransparency.ch`

func TestParseSmallDomain(t *testing.T) {
	smallDomain, err := ktproton.ParseKtDomain(smallTestURL, "keytransparency.ch")
	if err != nil {
		t.Fatal(err)
	}
	if smallDomain.EpochID != 1676 {
		t.Fatalf("no match, got: %v, want: %v", smallDomain.EpochID, 1676)
	}
	if smallDomain.Version != 0 {
		t.Fatalf("no match, got: %v, want: %v", smallDomain.Version, 0)
	}
	if smallDomain.KtBaseDomain != "keytransparency.ch" {
		t.Fatalf("no match, got: %v, want: %v", smallDomain.KtBaseDomain, "keytransparency.ch")
	}
}

func TestParseFullDomain(t *testing.T) {
	largeDomain, err := ktproton.ParseKtDomainFull(fullTestURL, "keytransparency.ch", nil)
	if err != nil {
		t.Fatal(err)
	}
	if largeDomain.EpochID != 321 {
		t.Fatalf("no match, got: %v, want: %v", largeDomain.EpochID, 321)
	}
	if largeDomain.Version != 1 {
		t.Fatalf("no match, got: %v, want: %v", largeDomain.Version, 1)
	}
	expectedHash, err := hex.DecodeString("a78f116c473f70399a9ec6bae84f2f84e152ba803dd34b231ad9ccd389003f03")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(expectedHash, largeDomain.ChainHash) {
		t.Fatalf("no match")
	}
	if largeDomain.KtBaseDomain != "keytransparency.ch" {
		t.Fatalf("no match, got: %v, want: %v", largeDomain.KtBaseDomain, "keytransparency.ch")
	}
}
