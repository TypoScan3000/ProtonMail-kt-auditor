package ktproton_test

import (
	"encoding/json"
	"ktauditingserver/ktproton"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// TestHostEnvVariable is the name of the enivironment variable that is checked
// for a remote host name.
// e.g., os.Setenv(TestHostEnvVariable, "https://proton.black"
const TestHostEnvVariable string = "KT_TEST_HOST"

const exampleResponse = `{
    "Code": 1000,
    "EpochID": 500,
    "TreeHash": "58c8e5342da2159cb100a2faff3b28338a2bc4d0e410fe9444a51945b6c021a2",
    "ChainHash": "4fc86e6a14a64896cb021465eea370ac1f670a3f3cc3478551e3bfc5ef0a25ec",
    "ClaimedTime": 1694508955,
    "Certificate": "-----BEGIN CERTIFICATE-----\nMIIG9DCCBNygAwIBAgIQIkUuBoOxWkc1i18dDqcPvjANBgkqhkiG9w0BAQwFADBL\nMQswCQYDVQQGEwJBVDEQMA4GA1UEChMHWmVyb1NTTDEqMCgGA1UEAxMhWmVyb1NT\nTCBSU0EgRG9tYWluIFNlY3VyZSBTaXRlIENBMB4XDTIzMDkxMjAwMDAwMFoXDTIz\nMTIxMTIzNTk1OVowKTEnMCUGA1UEAxMeZXBvY2guNTAwLjEua2V5dHJhbnNwYXJl\nbmN5LmNoMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAue7zDUJgSZd+\nyfBwFfXxRHM46gYRl868PtVqlGqqJq/9EcBAFm6eArbms3SaEWjukIZW/0ErsK2G\n29YTDWr0fwKJEuAGsP8khV04iaivFTql4NCdPMjWdh81iOrZS6sVa1c5DglhmeI5\nTcKNf0xXsCdcIXMzrB9SYyMjHiiUDsW/6X+HZVNIg8gxOfmqccdSp4AvHFoCLWnu\nQ8qFYS6N1+J13aaOQjWzZ02eYphYIAPZ25+92tK4m6Q6pUtC9omPM0yNS3k/Th88\n05UWMmFhKveaStFOHs+qguM2hZWTXLtL4oBXF+ZSDr/ZURXRxaiFBCJLir5325Nd\nFnIJR/P+NwIDAQABo4IC9DCCAvAwHwYDVR0jBBgwFoAUyNl4aKLZGWjVPXLeXwo+\n3LWGhqYwHQYDVR0OBBYEFI16np0ZyY653sFPj3BR5TpU/NyBMA4GA1UdDwEB/wQE\nAwIFoDAMBgNVHRMBAf8EAjAAMB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcD\nAjBJBgNVHSAEQjBAMDQGCysGAQQBsjEBAgJOMCUwIwYIKwYBBQUHAgEWF2h0dHBz\nOi8vc2VjdGlnby5jb20vQ1BTMAgGBmeBDAECATCBiAYIKwYBBQUHAQEEfDB6MEsG\nCCsGAQUFBzAChj9odHRwOi8vemVyb3NzbC5jcnQuc2VjdGlnby5jb20vWmVyb1NT\nTFJTQURvbWFpblNlY3VyZVNpdGVDQS5jcnQwKwYIKwYBBQUHMAGGH2h0dHA6Ly96\nZXJvc3NsLm9jc3Auc2VjdGlnby5jb20wggEEBgorBgEEAdZ5AgQCBIH1BIHyAPAA\ndgCt9776fP8QyIudPZwePhhqtGcpXc+xDCTKhYY069yCigAAAYqImmJQAAAEAwBH\nMEUCIQCNIjOkMxayUdrbwt9HiaADtmFmLpq6ogSx/P03LmkGvQIgTA8DybxyQ1w1\n6R5tqyfduIKHuxgDJn2h1Nu/HRecKnkAdgB6MoxU2LcttiDqOOBSHumEFnAyE4VN\nO9IrwTpXo1LrUgAAAYqImmKvAAAEAwBHMEUCIBb2e7Dp8aN1e7U6UsQ10SFXENvD\nYMCrvEWGrrCPwfwNAiEA51XeNucg2+smoaWjc08ABbY2lWUFI5bXmbA8xaa6A5Ew\ngZIGA1UdEQSBijCBh4IeZXBvY2guNTAwLjEua2V5dHJhbnNwYXJlbmN5LmNogmU0\nZmM4NmU2YTE0YTY0ODk2Y2IwMjE0NjVlZWEzNzBhYy4xZjY3MGEzZjNjYzM0Nzg1\nNTFlM2JmYzVlZjBhMjVlYy4xNjk0NTA4OTE1LjUwMC4xLmtleXRyYW5zcGFyZW5j\neS5jaDANBgkqhkiG9w0BAQwFAAOCAgEAWe6C1HCNW12Z+p6HMTkWkaZDnSAaouZE\ncVJlxLgquEwWheo+dqKD/ODcZQ2B97J3CRKs9EskWpkZl//G7KEgO5uoarGab5Ke\nUdo7jcsMOr3U8tCJmL7tAPwIT9rrjRocpaYgkWIvSvo+Tl2WystvfmdY5mKI4+S3\npUNTXPD1OnsNH+3juwBG5xD+6ycSBs5oVDynArQWrcrPm05kAqpJtceG5Y3DFUic\nCyGyPIJzMnSV4RrXAr5nW3fi+wRcwQou9Q+tCeZuKSPdFXpXq+0CXuPpasgYy+zC\ngU0noij6vVV48WlSmaCQwiJWqHaTx3fTNljZcDmhEcFgr4jV6RPLPl1uQOXLg4Xq\nvjGFE8e6KJDskbJb4dWpMBnniGtHANESM1kZ5aJJp9sxLvuAP3PmI5lzxI/FuNsL\nAGSFuySiJKDc3Oq0Pbt404ykuWawIG0+snG4YOn6y5+jttwjk71rnmOzy5OXpIPq\nlrYzqOxH1jN42l2Tg3cxcwOcLE7rzAt5vXIYIjfUeXSulfPUicUhsPtDjd+pl9/R\nNMmvYmhCZRwzhBTNrK3vMFLXUCJA9YMdWj7djNF8dTjRX/CUF0+d0b20w6IjbmGI\npVvGb6ayUSGmR3qjjcjV0Qw6DAei1MPIL2HCFbOeYJgNrcwiZlfowXIDH0ZoITDH\nyFPEuKnp6XA=\n-----END CERTIFICATE-----\n\n-----BEGIN CERTIFICATE-----\nMIIG1TCCBL2gAwIBAgIQbFWr29AHksedBwzYEZ7WvzANBgkqhkiG9w0BAQwFADCB\niDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCk5ldyBKZXJzZXkxFDASBgNVBAcTC0pl\ncnNleSBDaXR5MR4wHAYDVQQKExVUaGUgVVNFUlRSVVNUIE5ldHdvcmsxLjAsBgNV\nBAMTJVVTRVJUcnVzdCBSU0EgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkwHhcNMjAw\nMTMwMDAwMDAwWhcNMzAwMTI5MjM1OTU5WjBLMQswCQYDVQQGEwJBVDEQMA4GA1UE\nChMHWmVyb1NTTDEqMCgGA1UEAxMhWmVyb1NTTCBSU0EgRG9tYWluIFNlY3VyZSBT\naXRlIENBMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAhmlzfqO1Mdgj\n4W3dpBPTVBX1AuvcAyG1fl0dUnw/MeueCWzRWTheZ35LVo91kLI3DDVaZKW+TBAs\nJBjEbYmMwcWSTWYCg5334SF0+ctDAsFxsX+rTDh9kSrG/4mp6OShubLaEIUJiZo4\nt873TuSd0Wj5DWt3DtpAG8T35l/v+xrN8ub8PSSoX5Vkgw+jWf4KQtNvUFLDq8mF\nWhUnPL6jHAADXpvs4lTNYwOtx9yQtbpxwSt7QJY1+ICrmRJB6BuKRt/jfDJF9Jsc\nRQVlHIxQdKAJl7oaVnXgDkqtk2qddd3kCDXd74gv813G91z7CjsGyJ93oJIlNS3U\ngFbD6V54JMgZ3rSmotYbz98oZxX7MKbtCm1aJ/q+hTv2YK1yMxrnfcieKmOYBbFD\nhnW5O6RMA703dBK92j6XRN2EttLkQuujZgy+jXRKtaWMIlkNkWJmOiHmErQngHvt\niNkIcjJumq1ddFX4iaTI40a6zgvIBtxFeDs2RfcaH73er7ctNUUqgQT5rFgJhMmF\nx76rQgB5OZUkodb5k2ex7P+Gu4J86bS15094UuYcV09hVeknmTh5Ex9CBKipLS2W\n2wKBakf+aVYnNCU6S0nASqt2xrZpGC1v7v6DhuepyyJtn3qSV2PoBiU5Sql+aARp\nwUibQMGm44gjyNDqDlVp+ShLQlUH9x8CAwEAAaOCAXUwggFxMB8GA1UdIwQYMBaA\nFFN5v1qqK0rPVIDh2JvAnfKyA2bLMB0GA1UdDgQWBBTI2XhootkZaNU9ct5fCj7c\ntYaGpjAOBgNVHQ8BAf8EBAMCAYYwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHSUE\nFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwIgYDVR0gBBswGTANBgsrBgEEAbIxAQIC\nTjAIBgZngQwBAgEwUAYDVR0fBEkwRzBFoEOgQYY/aHR0cDovL2NybC51c2VydHJ1\nc3QuY29tL1VTRVJUcnVzdFJTQUNlcnRpZmljYXRpb25BdXRob3JpdHkuY3JsMHYG\nCCsGAQUFBwEBBGowaDA/BggrBgEFBQcwAoYzaHR0cDovL2NydC51c2VydHJ1c3Qu\nY29tL1VTRVJUcnVzdFJTQUFkZFRydXN0Q0EuY3J0MCUGCCsGAQUFBzABhhlodHRw\nOi8vb2NzcC51c2VydHJ1c3QuY29tMA0GCSqGSIb3DQEBDAUAA4ICAQAVDwoIzQDV\nercT0eYqZjBNJ8VNWwVFlQOtZERqn5iWnEVaLZZdzxlbvz2Fx0ExUNuUEgYkIVM4\nYocKkCQ7hO5noicoq/DrEYH5IuNcuW1I8JJZ9DLuB1fYvIHlZ2JG46iNbVKA3ygA\nEz86RvDQlt2C494qqPVItRjrz9YlJEGT0DrttyApq0YLFDzf+Z1pkMhh7c+7fXeJ\nqmIhfJpduKc8HEQkYQQShen426S3H0JrIAbKcBCiyYFuOhfyvuwVCFDfFvrjADjd\n4jX1uQXd161IyFRbm89s2Oj5oU1wDYz5sx+hoCuh6lSs+/uPuWomIq3y1GDFNafW\n+LsHBU16lQo5Q2yh25laQsKRgyPmMpHJ98edm6y2sHUabASmRHxvGiuwwE25aDU0\n2SAeepyImJ2CzB80YG7WxlynHqNhpE7xfC7PzQlLgmfEHdU+tHFeQazRQnrFkW2W\nkqRGIq7cKRnyypvjPMkjeiV9lRdAM9fSJvsB3svUuu1coIG1xxI1yegoGM4r5QP4\nRGIVvYaiI76C0djoSbQ/dkIUUXQuB8AL5jyH34g3BZaaXyvpmnV4ilppMXVAnAYG\nON51WhJ6W0xNdNJwzYASZYH+tmCWI+N60Gv2NNMGHwMZ7e9bXgzUCZH5FaBFDGR5\nS9VWqHB73Q+OyIVvIbKYcSc2w/aSuFKGSA==\n-----END CERTIFICATE-----",
    "CertificateIssuer": 1,
    "CertificateTime": 1694508915,
    "Domain": "keytransparency.ch",
    "StartEpochID": 1,
    "PrevChainHash": "f70f924ef924b9a2ad849a4855c24fa5110a38173bec123f5bb3026a1fd0f04c"
}`

func TestEpochResponseParse(t *testing.T) {
	const expectedCode = 1000
	const expectedChainHash = "4fc86e6a14a64896cb021465eea370ac1f670a3f3cc3478551e3bfc5ef0a25ec"
	epochResponse := &ktproton.EpochResponse{}
	if err := json.Unmarshal([]byte(exampleResponse), epochResponse); err != nil {
		t.Fatal(err)
	}
	if epochResponse.Code != expectedCode {
		t.Fatalf("code does not match, got: %v, want: %v", epochResponse.Code, expectedCode)
	}
	if epochResponse.ChainHash != expectedChainHash {
		t.Fatalf("chain hash does not match, got: %v, want: %v", epochResponse.ChainHash, expectedChainHash)
	}
}

func TestGetEpoch(t *testing.T) {
	const epochID = 500
	var client *ktproton.Client
	if host, found := os.LookupEnv(TestHostEnvVariable); found {
		client = getTestClientHost(host)
	} else {
		var ts *httptest.Server
		client, ts = ktproton.GetMockClient()
		defer ts.Close()
	}
	response, err := client.GetEpoch(epochID)
	if err != nil {
		t.Fatal(err)
	}
	if response.EpochID != epochID {
		t.Fatalf("responded epoch id does not match, got: %v, want: %v", response.EpochID, epochID)
	}
}

func TestGetEpochsSince(t *testing.T) {
	const epochID = 500
	var client *ktproton.Client
	if host, found := os.LookupEnv(TestHostEnvVariable); found {
		client = getTestClientHost(host)
	} else {
		var ts *httptest.Server
		client, ts = ktproton.GetMockClient()
		defer ts.Close()
	}
	pageIterator, cancel := client.GetEpochsSince(epochID)
	defer cancel()
	response := <-pageIterator
	if response.Err != nil {
		t.Fatal(response.Err)
	}
	if len(response.Epochs) != 3 {
		t.Fatalf("expected 3 epochs in response, got: %d", len(response.Epochs))
	}
	if response.Epochs[0].EpochID != epochID {
		t.Fatalf("first epoch should be %d, got: %d", epochID, response.Epochs[0].EpochID)
	}
}

func getTestClientHost(host string) *ktproton.Client {
	return ktproton.NewClient(host, &http.Client{})
}
