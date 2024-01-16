package ctstate

import (
	"fmt"
	"net/http"
	"net/http/httptest"
)

const exampleCrtShRequest = `[
    {
        "issuer_ca_id": 158800,
        "issuer_name": "C=AT, O=ZeroSSL, CN=ZeroSSL RSA Domain Secure Site CA",
        "common_name": "epoch.500.1.keytransparency.ch",
        "name_value": "epoch.500.1.keytransparency.ch",
        "id": 10555486442,
        "entry_timestamp": "2023-09-12T08:55:34.591",
        "not_before": "2023-09-12T00:00:00",
        "not_after": "2023-12-11T23:59:59",
        "serial_number": "22452e0683b15a47358b5f1d0ea70fbe"
    },
    {
        "issuer_ca_id": 158800,
        "issuer_name": "C=AT, O=ZeroSSL, CN=ZeroSSL RSA Domain Secure Site CA",
        "common_name": "epoch.500.1.keytransparency.ch",
        "name_value": "epoch.500.1.keytransparency.ch",
        "id": 10555486427,
        "entry_timestamp": "2023-09-12T08:55:33.712",
        "not_before": "2023-09-12T00:00:00",
        "not_after": "2023-12-11T23:59:59",
        "serial_number": "22452e0683b15a47358b5f1d0ea70fbe"
    }
]`

const certResponseExample = `-----BEGIN CERTIFICATE-----
MIIG9DCCBNygAwIBAgIQIkUuBoOxWkc1i18dDqcPvjANBgkqhkiG9w0BAQwFADBL
MQswCQYDVQQGEwJBVDEQMA4GA1UEChMHWmVyb1NTTDEqMCgGA1UEAxMhWmVyb1NT
TCBSU0EgRG9tYWluIFNlY3VyZSBTaXRlIENBMB4XDTIzMDkxMjAwMDAwMFoXDTIz
MTIxMTIzNTk1OVowKTEnMCUGA1UEAxMeZXBvY2guNTAwLjEua2V5dHJhbnNwYXJl
bmN5LmNoMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAue7zDUJgSZd+
yfBwFfXxRHM46gYRl868PtVqlGqqJq/9EcBAFm6eArbms3SaEWjukIZW/0ErsK2G
29YTDWr0fwKJEuAGsP8khV04iaivFTql4NCdPMjWdh81iOrZS6sVa1c5DglhmeI5
TcKNf0xXsCdcIXMzrB9SYyMjHiiUDsW/6X+HZVNIg8gxOfmqccdSp4AvHFoCLWnu
Q8qFYS6N1+J13aaOQjWzZ02eYphYIAPZ25+92tK4m6Q6pUtC9omPM0yNS3k/Th88
05UWMmFhKveaStFOHs+qguM2hZWTXLtL4oBXF+ZSDr/ZURXRxaiFBCJLir5325Nd
FnIJR/P+NwIDAQABo4IC9DCCAvAwHwYDVR0jBBgwFoAUyNl4aKLZGWjVPXLeXwo+
3LWGhqYwHQYDVR0OBBYEFI16np0ZyY653sFPj3BR5TpU/NyBMA4GA1UdDwEB/wQE
AwIFoDAMBgNVHRMBAf8EAjAAMB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcD
AjBJBgNVHSAEQjBAMDQGCysGAQQBsjEBAgJOMCUwIwYIKwYBBQUHAgEWF2h0dHBz
Oi8vc2VjdGlnby5jb20vQ1BTMAgGBmeBDAECATCBiAYIKwYBBQUHAQEEfDB6MEsG
CCsGAQUFBzAChj9odHRwOi8vemVyb3NzbC5jcnQuc2VjdGlnby5jb20vWmVyb1NT
TFJTQURvbWFpblNlY3VyZVNpdGVDQS5jcnQwKwYIKwYBBQUHMAGGH2h0dHA6Ly96
ZXJvc3NsLm9jc3Auc2VjdGlnby5jb20wggEEBgorBgEEAdZ5AgQCBIH1BIHyAPAA
dgCt9776fP8QyIudPZwePhhqtGcpXc+xDCTKhYY069yCigAAAYqImmJQAAAEAwBH
MEUCIQCNIjOkMxayUdrbwt9HiaADtmFmLpq6ogSx/P03LmkGvQIgTA8DybxyQ1w1
6R5tqyfduIKHuxgDJn2h1Nu/HRecKnkAdgB6MoxU2LcttiDqOOBSHumEFnAyE4VN
O9IrwTpXo1LrUgAAAYqImmKvAAAEAwBHMEUCIBb2e7Dp8aN1e7U6UsQ10SFXENvD
YMCrvEWGrrCPwfwNAiEA51XeNucg2+smoaWjc08ABbY2lWUFI5bXmbA8xaa6A5Ew
gZIGA1UdEQSBijCBh4IeZXBvY2guNTAwLjEua2V5dHJhbnNwYXJlbmN5LmNogmU0
ZmM4NmU2YTE0YTY0ODk2Y2IwMjE0NjVlZWEzNzBhYy4xZjY3MGEzZjNjYzM0Nzg1
NTFlM2JmYzVlZjBhMjVlYy4xNjk0NTA4OTE1LjUwMC4xLmtleXRyYW5zcGFyZW5j
eS5jaDANBgkqhkiG9w0BAQwFAAOCAgEAWe6C1HCNW12Z+p6HMTkWkaZDnSAaouZE
cVJlxLgquEwWheo+dqKD/ODcZQ2B97J3CRKs9EskWpkZl//G7KEgO5uoarGab5Ke
Udo7jcsMOr3U8tCJmL7tAPwIT9rrjRocpaYgkWIvSvo+Tl2WystvfmdY5mKI4+S3
pUNTXPD1OnsNH+3juwBG5xD+6ycSBs5oVDynArQWrcrPm05kAqpJtceG5Y3DFUic
CyGyPIJzMnSV4RrXAr5nW3fi+wRcwQou9Q+tCeZuKSPdFXpXq+0CXuPpasgYy+zC
gU0noij6vVV48WlSmaCQwiJWqHaTx3fTNljZcDmhEcFgr4jV6RPLPl1uQOXLg4Xq
vjGFE8e6KJDskbJb4dWpMBnniGtHANESM1kZ5aJJp9sxLvuAP3PmI5lzxI/FuNsL
AGSFuySiJKDc3Oq0Pbt404ykuWawIG0+snG4YOn6y5+jttwjk71rnmOzy5OXpIPq
lrYzqOxH1jN42l2Tg3cxcwOcLE7rzAt5vXIYIjfUeXSulfPUicUhsPtDjd+pl9/R
NMmvYmhCZRwzhBTNrK3vMFLXUCJA9YMdWj7djNF8dTjRX/CUF0+d0b20w6IjbmGI
pVvGb6ayUSGmR3qjjcjV0Qw6DAei1MPIL2HCFbOeYJgNrcwiZlfowXIDH0ZoITDH
yFPEuKnp6XA=
-----END CERTIFICATE-----
`

const certResponseExampleSecond = `-----BEGIN CERTIFICATE-----
MIIGATCCA+mgAwIBAgIQIkUuBoOxWkc1i18dDqcPvjANBgkqhkiG9w0BAQwFADBL
MQswCQYDVQQGEwJBVDEQMA4GA1UEChMHWmVyb1NTTDEqMCgGA1UEAxMhWmVyb1NT
TCBSU0EgRG9tYWluIFNlY3VyZSBTaXRlIENBMB4XDTIzMDkxMjAwMDAwMFoXDTIz
MTIxMTIzNTk1OVowKTEnMCUGA1UEAxMeZXBvY2guNTAwLjEua2V5dHJhbnNwYXJl
bmN5LmNoMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAue7zDUJgSZd+
yfBwFfXxRHM46gYRl868PtVqlGqqJq/9EcBAFm6eArbms3SaEWjukIZW/0ErsK2G
29YTDWr0fwKJEuAGsP8khV04iaivFTql4NCdPMjWdh81iOrZS6sVa1c5DglhmeI5
TcKNf0xXsCdcIXMzrB9SYyMjHiiUDsW/6X+HZVNIg8gxOfmqccdSp4AvHFoCLWnu
Q8qFYS6N1+J13aaOQjWzZ02eYphYIAPZ25+92tK4m6Q6pUtC9omPM0yNS3k/Th88
05UWMmFhKveaStFOHs+qguM2hZWTXLtL4oBXF+ZSDr/ZURXRxaiFBCJLir5325Nd
FnIJR/P+NwIDAQABo4ICATCCAf0wHwYDVR0jBBgwFoAUyNl4aKLZGWjVPXLeXwo+
3LWGhqYwHQYDVR0OBBYEFI16np0ZyY653sFPj3BR5TpU/NyBMA4GA1UdDwEB/wQE
AwIFoDAMBgNVHRMBAf8EAjAAMB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcD
AjBJBgNVHSAEQjBAMDQGCysGAQQBsjEBAgJOMCUwIwYIKwYBBQUHAgEWF2h0dHBz
Oi8vc2VjdGlnby5jb20vQ1BTMAgGBmeBDAECATCBiAYIKwYBBQUHAQEEfDB6MEsG
CCsGAQUFBzAChj9odHRwOi8vemVyb3NzbC5jcnQuc2VjdGlnby5jb20vWmVyb1NT
TFJTQURvbWFpblNlY3VyZVNpdGVDQS5jcnQwKwYIKwYBBQUHMAGGH2h0dHA6Ly96
ZXJvc3NsLm9jc3Auc2VjdGlnby5jb20wEwYKKwYBBAHWeQIEAwEB/wQCBQAwgZIG
A1UdEQSBijCBh4IeZXBvY2guNTAwLjEua2V5dHJhbnNwYXJlbmN5LmNogmU0ZmM4
NmU2YTE0YTY0ODk2Y2IwMjE0NjVlZWEzNzBhYy4xZjY3MGEzZjNjYzM0Nzg1NTFl
M2JmYzVlZjBhMjVlYy4xNjk0NTA4OTE1LjUwMC4xLmtleXRyYW5zcGFyZW5jeS5j
aDANBgkqhkiG9w0BAQwFAAOCAgEAFhxIoPOI90TV9oqLrnxsm+MoYB2TM3UgJxat
+UVtxZCbcc5m24SxJ7jPYC5CeVZiTqISHLF1ADpvxJ3RwQLR5FACqTzCoL4FSG/x
ZbeGJSJBwCz+qvmBvs/mskRwnY+HU5UuWDaURZLowjDCEwerj8fCoCRESd+Z2Lf/
wnaKSte8nVPLK8CVtschWqrlxckKY6clvBTJ5aQ+ZjkUQ/2S633D9Afz3edVbAEw
EabRJ+2iwjVgJ7ZBmdQOMaFmU43DBtAFKctxROsMhGsXSuMKiJm1sEDpQynCZRrP
RzlPXf8/vu6UFmPYRYcLYZ3B9zQbI+0gnuA9oWMFYZzvOVdgen+hfUnX88ja1HcK
Rphs68Lh5uk65TXPTkkTAK6YZzVx6reUoahIbHDL2kzdUQ20F4fIxvwQdb0sfg0U
VFnmYt0y7d04voKG2vGfqKrHqDM+zteTzYwWSiWBY1i1CIMLYlXKzUZMpT3hamrA
TMz5EpqRQsnVzh7PJ8mKaNZH5DUdiqUNx18sbstalmTJh9nntNTab7XbskI/EyhK
H4V7Nl+nch9r3mjo2BUQIZpRIIi/rsB+Ql5/oeEGcscEdO4X7eWAEfTOmtTzeNLL
sd2fcqKoO+a3xqPqSVjf4eo6fdnpNG7lqIVTZvazzoFWQ7Yq6NZY6sU0q0hKV15O
elrB35M=
-----END CERTIFICATE-----
`

// GetMockCrtShClient returns a mock client for crt.sh.
func GetMockCrtShClient(epochID int, version int, domain string) (*CrtShClient, *httptest.Server) {
	searchDomain := fmt.Sprintf("epoch.%d.%d.%v", epochID, version, domain)
	router := http.NewServeMux()
	router.HandleFunc("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("Identity") == searchDomain {
			fmt.Fprintln(w, exampleCrtShRequest)
		}
		if r.FormValue("d") == "10555486442" {
			fmt.Fprint(w, certResponseExample)
		} else if r.FormValue("d") == "10555486427" {
			fmt.Fprint(w, certResponseExampleSecond)
		}
	}))
	ts := httptest.NewServer(router)
	client := NewCrtShClient()
	client.crtShDomain = ts.URL
	return client, ts
}
