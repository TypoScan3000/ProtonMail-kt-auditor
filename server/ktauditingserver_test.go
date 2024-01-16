package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"ktauditingserver/auditor"
	"ktauditingserver/ktproton"
	"math/big"
	"net"
	"os"
	"testing"
	"time"
)

const (
	initStateEpochID        = 900
	completeStateEpochID    = 901
	skipStateEpochID        = 902
	waitingTimeMilliseconds = 100
)

var ktProtonAPIResponses = map[int]string{
	initStateEpochID: `{
		"Code": 1000,
		"EpochID": 900,
		"TreeHash": "2350e4e54bdb353e05c15828f2742cac5656f44462b902c30fa608e8c787ffc3",
		"ChainHash": "3f1094e44e101eba65f96b3b47fc35ebffd265548a9716a0b80aeb1a8ac17f6c",
		"ClaimedTime": 1700384967,
		"Certificate": "-----BEGIN CERTIFICATE-----\nMIIG9DCCBNygAwIBAgIQIH51HuO6i+yzRbwgiggJVDANBgkqhkiG9w0BAQwFADBL\nMQswCQYDVQQGEwJBVDEQMA4GA1UEChMHWmVyb1NTTDEqMCgGA1UEAxMhWmVyb1NT\nTCBSU0EgRG9tYWluIFNlY3VyZSBTaXRlIENBMB4XDTIzMTExOTAwMDAwMFoXDTI0\nMDIxNzIzNTk1OVowKTEnMCUGA1UEAxMeZXBvY2guOTAwLjEua2V5dHJhbnNwYXJl\nbmN5LmNoMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA38XNImgo1hJm\nrIXnhq09AT3Fdd/VZYkaUnGBkEvpCmr0Bz7tKOTS13YhTJOlGAoDz8FixQ3DISMW\nuHN5jQNeP2Ii/14TT4i9IgnjqIIhmDgGgzGHW4hL1WwBOc/F4C2EiOiaNYisd9ut\nqrsatB44UM8GSxDJcSVZht18TsAktSgDmCvGEYuS4xe5OEaXjZ2L7Rg/9ToPmtax\n5NdfUn0ElkARiMae+9ROihstHZd6K2swfrIKhfJRN+uC5nSjQN87x2zUSyf9EdSN\n/XTzNOEPEHkiD3xZv8Chzq+4juau3VNHitbqZFZjx1p9w3PX7/yJz0ZFUSQnSl6r\n5zrJA/pYRwIDAQABo4IC9DCCAvAwHwYDVR0jBBgwFoAUyNl4aKLZGWjVPXLeXwo+\n3LWGhqYwHQYDVR0OBBYEFDOARJ7+ML+oPJWW9EZSZBkCRv6cMA4GA1UdDwEB/wQE\nAwIFoDAMBgNVHRMBAf8EAjAAMB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcD\nAjBJBgNVHSAEQjBAMDQGCysGAQQBsjEBAgJOMCUwIwYIKwYBBQUHAgEWF2h0dHBz\nOi8vc2VjdGlnby5jb20vQ1BTMAgGBmeBDAECATCBiAYIKwYBBQUHAQEEfDB6MEsG\nCCsGAQUFBzAChj9odHRwOi8vemVyb3NzbC5jcnQuc2VjdGlnby5jb20vWmVyb1NT\nTFJTQURvbWFpblNlY3VyZVNpdGVDQS5jcnQwKwYIKwYBBQUHMAGGH2h0dHA6Ly96\nZXJvc3NsLm9jc3Auc2VjdGlnby5jb20wggEEBgorBgEEAdZ5AgQCBIH1BIHyAPAA\ndgB2/4g/Crb7lVHCYcz1h7o0tKTNuyncaEIKn+ZnTFo6dAAAAYvm1tVJAAAEAwBH\nMEUCIQDtebXbEv05HQBVJwozFunkeay2LVmpFv6ZVeXrcgAuuAIgDATbuJhiq2WT\nIldTZ0tPmNbaRdBan11e9EvGuqoGZ8sAdgA7U3d1Pi25gE6LMFsG/kA7Z9hPw/TH\nvQANLXJv4frUFwAAAYvm1tXkAAAEAwBHMEUCIElN7EQ8+RiXk3+irCX0Cmlln8Jk\n5nQ3Jinl4MPZ9DLDAiEArl2Q83CQDCOj8AslazYvnFoLDPXOD7jeL5qSf5VKzkww\ngZIGA1UdEQSBijCBh4IeZXBvY2guOTAwLjEua2V5dHJhbnNwYXJlbmN5LmNogmUz\nZjEwOTRlNDRlMTAxZWJhNjVmOTZiM2I0N2ZjMzVlYi5mZmQyNjU1NDhhOTcxNmEw\nYjgwYWViMWE4YWMxN2Y2Yy4xNzAwMzg0ODgyLjkwMC4xLmtleXRyYW5zcGFyZW5j\neS5jaDANBgkqhkiG9w0BAQwFAAOCAgEAhgo6cnV7vR3PztHNwA3XvywQmgeKecz+\nyNjPbFM39PYKw/dTluVLjp27CYQpCJ+IHoVbce3D3ONNTzf1SIFbNIpYSJftBNmH\nGaXs7I0D0l8yMOyOcfwM99P2PMUQ2QCYGjTa8Akf07/nHNGYob2klyCUVvB8y2F7\ndQKKM2lszVRvf/0ySxmMRB9DNEx/xPuWon2hkJa3+mWu3hjlF2rVg9rwzCU0N4zS\n8GoUnGgs2cG13+v1oXGlpPxTN+I5JMWRRaIPzYbVX5StaKGHpAamETCrvnAjHRSB\nyy5C8oR0sRBccmWi4Wz/0B02dVljGrwknwBB5XdN2kBloeYngMV+fh0D3lx3j4T6\niNXFWccVAfnSXGOwxqzfdkTe4PMmO3c4v5XiQc4UXv++6bVeLj0SaYXtrl8C7aZB\nUKokSBzTP8WSvvKXSyhZLJd8hYDCT/9D/eV5zeHEQLAGsBxQdy4z251ePMyvTHjU\nVJZu885NljPJ0AdVmSb8PsAHb8qbwfIkBYFvh0GNcc9/plP6YtJgYdysPXIFsyxx\n67MFCv51xlEq/vPdXaX/GYsf2sklez4dUJPa0PdxSMBXrTcV3sxoZYetuqYCkcgZ\n83mxv98kO5bV2l2DXJIUzHI4ZD6zJspdMNWHQOXdOjNJCWyLW4Bw5HR6GPx0DGiF\nhqAjLXaatx4=\n-----END CERTIFICATE-----\n\n-----BEGIN CERTIFICATE-----\nMIIG1TCCBL2gAwIBAgIQbFWr29AHksedBwzYEZ7WvzANBgkqhkiG9w0BAQwFADCB\niDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCk5ldyBKZXJzZXkxFDASBgNVBAcTC0pl\ncnNleSBDaXR5MR4wHAYDVQQKExVUaGUgVVNFUlRSVVNUIE5ldHdvcmsxLjAsBgNV\nBAMTJVVTRVJUcnVzdCBSU0EgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkwHhcNMjAw\nMTMwMDAwMDAwWhcNMzAwMTI5MjM1OTU5WjBLMQswCQYDVQQGEwJBVDEQMA4GA1UE\nChMHWmVyb1NTTDEqMCgGA1UEAxMhWmVyb1NTTCBSU0EgRG9tYWluIFNlY3VyZSBT\naXRlIENBMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAhmlzfqO1Mdgj\n4W3dpBPTVBX1AuvcAyG1fl0dUnw/MeueCWzRWTheZ35LVo91kLI3DDVaZKW+TBAs\nJBjEbYmMwcWSTWYCg5334SF0+ctDAsFxsX+rTDh9kSrG/4mp6OShubLaEIUJiZo4\nt873TuSd0Wj5DWt3DtpAG8T35l/v+xrN8ub8PSSoX5Vkgw+jWf4KQtNvUFLDq8mF\nWhUnPL6jHAADXpvs4lTNYwOtx9yQtbpxwSt7QJY1+ICrmRJB6BuKRt/jfDJF9Jsc\nRQVlHIxQdKAJl7oaVnXgDkqtk2qddd3kCDXd74gv813G91z7CjsGyJ93oJIlNS3U\ngFbD6V54JMgZ3rSmotYbz98oZxX7MKbtCm1aJ/q+hTv2YK1yMxrnfcieKmOYBbFD\nhnW5O6RMA703dBK92j6XRN2EttLkQuujZgy+jXRKtaWMIlkNkWJmOiHmErQngHvt\niNkIcjJumq1ddFX4iaTI40a6zgvIBtxFeDs2RfcaH73er7ctNUUqgQT5rFgJhMmF\nx76rQgB5OZUkodb5k2ex7P+Gu4J86bS15094UuYcV09hVeknmTh5Ex9CBKipLS2W\n2wKBakf+aVYnNCU6S0nASqt2xrZpGC1v7v6DhuepyyJtn3qSV2PoBiU5Sql+aARp\nwUibQMGm44gjyNDqDlVp+ShLQlUH9x8CAwEAAaOCAXUwggFxMB8GA1UdIwQYMBaA\nFFN5v1qqK0rPVIDh2JvAnfKyA2bLMB0GA1UdDgQWBBTI2XhootkZaNU9ct5fCj7c\ntYaGpjAOBgNVHQ8BAf8EBAMCAYYwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHSUE\nFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwIgYDVR0gBBswGTANBgsrBgEEAbIxAQIC\nTjAIBgZngQwBAgEwUAYDVR0fBEkwRzBFoEOgQYY/aHR0cDovL2NybC51c2VydHJ1\nc3QuY29tL1VTRVJUcnVzdFJTQUNlcnRpZmljYXRpb25BdXRob3JpdHkuY3JsMHYG\nCCsGAQUFBwEBBGowaDA/BggrBgEFBQcwAoYzaHR0cDovL2NydC51c2VydHJ1c3Qu\nY29tL1VTRVJUcnVzdFJTQUFkZFRydXN0Q0EuY3J0MCUGCCsGAQUFBzABhhlodHRw\nOi8vb2NzcC51c2VydHJ1c3QuY29tMA0GCSqGSIb3DQEBDAUAA4ICAQAVDwoIzQDV\nercT0eYqZjBNJ8VNWwVFlQOtZERqn5iWnEVaLZZdzxlbvz2Fx0ExUNuUEgYkIVM4\nYocKkCQ7hO5noicoq/DrEYH5IuNcuW1I8JJZ9DLuB1fYvIHlZ2JG46iNbVKA3ygA\nEz86RvDQlt2C494qqPVItRjrz9YlJEGT0DrttyApq0YLFDzf+Z1pkMhh7c+7fXeJ\nqmIhfJpduKc8HEQkYQQShen426S3H0JrIAbKcBCiyYFuOhfyvuwVCFDfFvrjADjd\n4jX1uQXd161IyFRbm89s2Oj5oU1wDYz5sx+hoCuh6lSs+/uPuWomIq3y1GDFNafW\n+LsHBU16lQo5Q2yh25laQsKRgyPmMpHJ98edm6y2sHUabASmRHxvGiuwwE25aDU0\n2SAeepyImJ2CzB80YG7WxlynHqNhpE7xfC7PzQlLgmfEHdU+tHFeQazRQnrFkW2W\nkqRGIq7cKRnyypvjPMkjeiV9lRdAM9fSJvsB3svUuu1coIG1xxI1yegoGM4r5QP4\nRGIVvYaiI76C0djoSbQ/dkIUUXQuB8AL5jyH34g3BZaaXyvpmnV4ilppMXVAnAYG\nON51WhJ6W0xNdNJwzYASZYH+tmCWI+N60Gv2NNMGHwMZ7e9bXgzUCZH5FaBFDGR5\nS9VWqHB73Q+OyIVvIbKYcSc2w/aSuFKGSA==\n-----END CERTIFICATE-----",
		"CertificateIssuer": 1,
		"CertificateTime": 1700384882,
		"Domain": "keytransparency.ch",
		"StartEpochID": 374,
		"PrevChainHash": "798ddcd63595aa668fe8fa02d2f2a33a492cb695062b6e5d0cfab04ea80597b0"
	}`,
	completeStateEpochID: `{
		"Code": 1000,
		"EpochID": 901,
		"TreeHash": "3264ed52b8f4479001f4b138ea6b3c9e15ac77c723f8d34fe16a72a065d9dc63",
		"ChainHash": "9a7748fea656753f0c1f7c6fb4fbb49a930694fbb37458550940b7e1c4935b0e",
		"ClaimedTime": 1700399905,
		"Certificate": "-----BEGIN CERTIFICATE-----\nMIIGczCCBVugAwIBAgISBAwPhfz7C+89YuoHN6b8xHx6MA0GCSqGSIb3DQEBCwUA\nMDIxCzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1MZXQncyBFbmNyeXB0MQswCQYDVQQD\nEwJSMzAeFw0yMzExMTkxMjE4MjRaFw0yNDAyMTcxMjE4MjNaMCkxJzAlBgNVBAMT\nHmVwb2NoLjkwMS4xLmtleXRyYW5zcGFyZW5jeS5jaDCCAiIwDQYJKoZIhvcNAQEB\nBQADggIPADCCAgoCggIBAN2e/vP9EqrRnLMt9+Ch+GzvivuRnB61XmAphJZu40JM\nH0GGwEkSLU9I4JmVQqismnzF6yB1BXO70nc2Kllx8c6dXK0sAB7BPbP8YGv8V/LE\nceSpvD9cJ6RuxbM8x8UH1fvYbv8lVQrUJJBxPNAJNMRSYTiHpDHWBxzv/nYmr7k0\nBMxhW0a1lRf33RH4iYj4sXMBi7UhxWWxWzb0HZXsFH+OZHbpaFIORB7F7mYbnwT7\nJ3zb3ezVO0dfrXkkPnSMXa3bTWREpibOy1i61hxmjeUlyrOydfio0pNHaq/Oit7r\n/CpIlnPEw7y9GfjSewI8lqmGaTFJF8Ucw6Uw2kRH7ndDRsg6CsDCkBHSGt04T4Bi\n0w8pUK/yWnZSGNB27OACig+ylqZUZRC8TjtdvLqirM7sls7SaEi+sGKIio2s0k6y\nvnm4Y8TxX2GD3S8hB9M5DVveS+NVAW7R48Tz8FCin4CI0aOUJpkEv8OKDDdGEbTd\nYm/TLSe3cJNKYY0r+biorV+UJgXC4+KrlXyDTRuqso+L4jI48ZrbQG4vYpTc9H6y\nep1CwopA9naVplvdh8jKMEKkQtnspw7FrGBapcFUXC3/UcokirbYj1JetoOjpCrq\nR5agMfSSHGxKxGSi30cePsJjS3VrG0EXH41FMnO1hCrNmgIxlc8uGygz6hCR9aTd\nAgMBAAGjggKKMIIChjAOBgNVHQ8BAf8EBAMCBaAwHQYDVR0lBBYwFAYIKwYBBQUH\nAwEGCCsGAQUFBwMCMAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFDOQP8M4y8q1kWE5\nk5s1oEKdauyaMB8GA1UdIwQYMBaAFBQusxe3WFbLrlAJQOYfr52LFMLGMFUGCCsG\nAQUFBwEBBEkwRzAhBggrBgEFBQcwAYYVaHR0cDovL3IzLm8ubGVuY3Iub3JnMCIG\nCCsGAQUFBzAChhZodHRwOi8vcjMuaS5sZW5jci5vcmcvMIGSBgNVHREEgYowgYeC\nZTlhNzc0OGZlYTY1Njc1M2YwYzFmN2M2ZmI0ZmJiNDlhLjkzMDY5NGZiYjM3NDU4\nNTUwOTQwYjdlMWM0OTM1YjBlLjE3MDAzOTk4NzcuOTAxLjEua2V5dHJhbnNwYXJl\nbmN5LmNogh5lcG9jaC45MDEuMS5rZXl0cmFuc3BhcmVuY3kuY2gwEwYDVR0gBAww\nCjAIBgZngQwBAgEwggEEBgorBgEEAdZ5AgQCBIH1BIHyAPAAdgA7U3d1Pi25gE6L\nMFsG/kA7Z9hPw/THvQANLXJv4frUFwAAAYvnu3hyAAAEAwBHMEUCIDSkpI0OW1rJ\nOVrNMKJvHMx8s9a/Gtx+09rahBpKadvYAiEA42bRW4vk22hWdm4QzkV45BD4qxfA\n5R344XF0bgL6+f8AdgB2/4g/Crb7lVHCYcz1h7o0tKTNuyncaEIKn+ZnTFo6dAAA\nAYvnu3iwAAAEAwBHMEUCIQCQsH2ekuP+fKeYnXLhUbUPnY+sBtuRrRfJHvJ4ZDHT\n+AIgHMmguyixNFlZzjIhNLt67Tx/hVChGXx7lqsDSrdH1MMwDQYJKoZIhvcNAQEL\nBQADggEBAEIsiNf+5th5X4ODBU9v+nT5wq1WpAj8RMw+ee4nwC2I33/T9WSZbqvT\n5GCfgd/P+yiRL2PCbvtqggoqzjFoptzCszaI723TA/r+vS52u1qD066xrIu5VMiY\ntERELkJfrixmpqHYH7IyjcPcieSLreP8rZGYrbvELb7vzzdJnCJjHy/xPMHssDJF\nsvzAbsXTnRLdikvtzCCeTnxTl5hkR0S1SB0zBSKw3rnhr3Vqkorqy2s4mf9BqyO2\ndd5xJUqk3/fPH73sABo3U8E6iv5NAAt6DvK9Zdpuj/J0+Ey2Z4N1u1AIq0mMf3lr\nHrEijLFG5w8o00/sOfgCWrRnhQy4N54=\n-----END CERTIFICATE-----\n\n-----BEGIN CERTIFICATE-----\nMIIFFjCCAv6gAwIBAgIRAJErCErPDBinU/bWLiWnX1owDQYJKoZIhvcNAQELBQAw\nTzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh\ncmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMjAwOTA0MDAwMDAw\nWhcNMjUwOTE1MTYwMDAwWjAyMQswCQYDVQQGEwJVUzEWMBQGA1UEChMNTGV0J3Mg\nRW5jcnlwdDELMAkGA1UEAxMCUjMwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK\nAoIBAQC7AhUozPaglNMPEuyNVZLD+ILxmaZ6QoinXSaqtSu5xUyxr45r+XXIo9cP\nR5QUVTVXjJ6oojkZ9YI8QqlObvU7wy7bjcCwXPNZOOftz2nwWgsbvsCUJCWH+jdx\nsxPnHKzhm+/b5DtFUkWWqcFTzjTIUu61ru2P3mBw4qVUq7ZtDpelQDRrK9O8Zutm\nNHz6a4uPVymZ+DAXXbpyb/uBxa3Shlg9F8fnCbvxK/eG3MHacV3URuPMrSXBiLxg\nZ3Vms/EY96Jc5lP/Ooi2R6X/ExjqmAl3P51T+c8B5fWmcBcUr2Ok/5mzk53cU6cG\n/kiFHaFpriV1uxPMUgP17VGhi9sVAgMBAAGjggEIMIIBBDAOBgNVHQ8BAf8EBAMC\nAYYwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMBMBIGA1UdEwEB/wQIMAYB\nAf8CAQAwHQYDVR0OBBYEFBQusxe3WFbLrlAJQOYfr52LFMLGMB8GA1UdIwQYMBaA\nFHm0WeZ7tuXkAXOACIjIGlj26ZtuMDIGCCsGAQUFBwEBBCYwJDAiBggrBgEFBQcw\nAoYWaHR0cDovL3gxLmkubGVuY3Iub3JnLzAnBgNVHR8EIDAeMBygGqAYhhZodHRw\nOi8veDEuYy5sZW5jci5vcmcvMCIGA1UdIAQbMBkwCAYGZ4EMAQIBMA0GCysGAQQB\ngt8TAQEBMA0GCSqGSIb3DQEBCwUAA4ICAQCFyk5HPqP3hUSFvNVneLKYY611TR6W\nPTNlclQtgaDqw+34IL9fzLdwALduO/ZelN7kIJ+m74uyA+eitRY8kc607TkC53wl\nikfmZW4/RvTZ8M6UK+5UzhK8jCdLuMGYL6KvzXGRSgi3yLgjewQtCPkIVz6D2QQz\nCkcheAmCJ8MqyJu5zlzyZMjAvnnAT45tRAxekrsu94sQ4egdRCnbWSDtY7kh+BIm\nlJNXoB1lBMEKIq4QDUOXoRgffuDghje1WrG9ML+Hbisq/yFOGwXD9RiX8F6sw6W4\navAuvDszue5L3sz85K+EC4Y/wFVDNvZo4TYXao6Z0f+lQKc0t8DQYzk1OXVu8rp2\nyJMC6alLbBfODALZvYH7n7do1AZls4I9d1P4jnkDrQoxB3UqQ9hVl3LEKQ73xF1O\nyK5GhDDX8oVfGKF5u+decIsH4YaTw7mP3GFxJSqv3+0lUFJoi5Lc5da149p90Ids\nhCExroL1+7mryIkXPeFM5TgO9r0rvZaBFOvV2z0gp35Z0+L4WPlbuEjN/lxPFin+\nHlUjr8gRsI3qfJOQFy/9rKIJR0Y/8Omwt/8oTWgy1mdeHmmjk7j1nYsvC9JSQ6Zv\nMldlTTKB3zhThV1+XWYp6rjd5JW1zbVWEkLNxE7GJThEUG3szgBVGP7pSWTUTsqX\nnLRbwHOoq7hHwg==\n-----END CERTIFICATE-----\n\n-----BEGIN CERTIFICATE-----\nMIIFYDCCBEigAwIBAgIQQAF3ITfU6UK47naqPGQKtzANBgkqhkiG9w0BAQsFADA/\nMSQwIgYDVQQKExtEaWdpdGFsIFNpZ25hdHVyZSBUcnVzdCBDby4xFzAVBgNVBAMT\nDkRTVCBSb290IENBIFgzMB4XDTIxMDEyMDE5MTQwM1oXDTI0MDkzMDE4MTQwM1ow\nTzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh\ncmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwggIiMA0GCSqGSIb3DQEB\nAQUAA4ICDwAwggIKAoICAQCt6CRz9BQ385ueK1coHIe+3LffOJCMbjzmV6B493XC\nov71am72AE8o295ohmxEk7axY/0UEmu/H9LqMZshftEzPLpI9d1537O4/xLxIZpL\nwYqGcWlKZmZsj348cL+tKSIG8+TA5oCu4kuPt5l+lAOf00eXfJlII1PoOK5PCm+D\nLtFJV4yAdLbaL9A4jXsDcCEbdfIwPPqPrt3aY6vrFk/CjhFLfs8L6P+1dy70sntK\n4EwSJQxwjQMpoOFTJOwT2e4ZvxCzSow/iaNhUd6shweU9GNx7C7ib1uYgeGJXDR5\nbHbvO5BieebbpJovJsXQEOEO3tkQjhb7t/eo98flAgeYjzYIlefiN5YNNnWe+w5y\nsR2bvAP5SQXYgd0FtCrWQemsAXaVCg/Y39W9Eh81LygXbNKYwagJZHduRze6zqxZ\nXmidf3LWicUGQSk+WT7dJvUkyRGnWqNMQB9GoZm1pzpRboY7nn1ypxIFeFntPlF4\nFQsDj43QLwWyPntKHEtzBRL8xurgUBN8Q5N0s8p0544fAQjQMNRbcTa0B7rBMDBc\nSLeCO5imfWCKoqMpgsy6vYMEG6KDA0Gh1gXxG8K28Kh8hjtGqEgqiNx2mna/H2ql\nPRmP6zjzZN7IKw0KKP/32+IVQtQi0Cdd4Xn+GOdwiK1O5tmLOsbdJ1Fu/7xk9TND\nTwIDAQABo4IBRjCCAUIwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYw\nSwYIKwYBBQUHAQEEPzA9MDsGCCsGAQUFBzAChi9odHRwOi8vYXBwcy5pZGVudHJ1\nc3QuY29tL3Jvb3RzL2RzdHJvb3RjYXgzLnA3YzAfBgNVHSMEGDAWgBTEp7Gkeyxx\n+tvhS5B1/8QVYIWJEDBUBgNVHSAETTBLMAgGBmeBDAECATA/BgsrBgEEAYLfEwEB\nATAwMC4GCCsGAQUFBwIBFiJodHRwOi8vY3BzLnJvb3QteDEubGV0c2VuY3J5cHQu\nb3JnMDwGA1UdHwQ1MDMwMaAvoC2GK2h0dHA6Ly9jcmwuaWRlbnRydXN0LmNvbS9E\nU1RST09UQ0FYM0NSTC5jcmwwHQYDVR0OBBYEFHm0WeZ7tuXkAXOACIjIGlj26Ztu\nMA0GCSqGSIb3DQEBCwUAA4IBAQAKcwBslm7/DlLQrt2M51oGrS+o44+/yQoDFVDC\n5WxCu2+b9LRPwkSICHXM6webFGJueN7sJ7o5XPWioW5WlHAQU7G75K/QosMrAdSW\n9MUgNTP52GE24HGNtLi1qoJFlcDyqSMo59ahy2cI2qBDLKobkx/J3vWraV0T9VuG\nWCLKTVXkcGdtwlfFRjlBz4pYg1htmf5X6DYO8A4jqv2Il9DjXA6USbW1FzXSLr9O\nhe8Y4IWS6wY7bCkjCWDcRQJMEhg76fsO3txE+FiYruq9RUWhiF1myv4Q6W+CyBFC\nDfvp7OOGAN6dEOM4+qR9sdjoSYKEBpsr6GtPAQw4dy753ec5\n-----END CERTIFICATE-----",
		"CertificateIssuer": 0,
		"CertificateTime": 1700399877,
		"Domain": "keytransparency.ch",
		"StartEpochID": 375,
		"PrevChainHash": "3f1094e44e101eba65f96b3b47fc35ebffd265548a9716a0b80aeb1a8ac17f6c"
	}`,
	skipStateEpochID: `{
		"Code": 1000,
		"EpochID": 902,
		"TreeHash": "f57ee3599c7aa2841222c6a9aee45e12d80f889b4e5d76a0e3e25ba6b004b47e",
		"ChainHash": "7d3b770184b959094410d3adfbdc820618feea187351dd49d80c41a621c99f39",
		"ClaimedTime": 1700414117,
		"Certificate": "-----BEGIN CERTIFICATE-----\nMIIG9TCCBN2gAwIBAgIQAivuhjCDM4YpRin+ZDArgjANBgkqhkiG9w0BAQwFADBL\nMQswCQYDVQQGEwJBVDEQMA4GA1UEChMHWmVyb1NTTDEqMCgGA1UEAxMhWmVyb1NT\nTCBSU0EgRG9tYWluIFNlY3VyZSBTaXRlIENBMB4XDTIzMTExOTAwMDAwMFoXDTI0\nMDIxNzIzNTk1OVowKTEnMCUGA1UEAxMeZXBvY2guOTAyLjEua2V5dHJhbnNwYXJl\nbmN5LmNoMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA/IPGQGAqokU3\nEDoCb1HcUdFYPlEjhkO9q+lJkhEKEXYKUe7+B3iktDpuDFX65UKYVLogqLYu8sVj\nuaDO8Z0gwNVGR+GjE1R2CCcoQCy/0zVY4Oct3r2kyGuohma5zsLGu35DL/j0O6p+\nCpxR0+E2x5mFVCOrJPcv+k64FGj/aEba+kkkia8OLQxvTBH6Bn3UxWzF13bSzACb\n/7pmS94Xta+ue0Q+cMLSLSRxDEKpKH7hkTH8WL5vSlNoHHJWv9bpX4JVA6QIRRoN\nneQkm67Wor4KNcuNw9jqK0HNwLaI/DZ2S5dtNAb9oeWZjsjBp2CTgovXpN/b13GI\nFAmJHjxHpwIDAQABo4IC9TCCAvEwHwYDVR0jBBgwFoAUyNl4aKLZGWjVPXLeXwo+\n3LWGhqYwHQYDVR0OBBYEFEiaEWiUD/FxqwRyDJi0aKwLO1qFMA4GA1UdDwEB/wQE\nAwIFoDAMBgNVHRMBAf8EAjAAMB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcD\nAjBJBgNVHSAEQjBAMDQGCysGAQQBsjEBAgJOMCUwIwYIKwYBBQUHAgEWF2h0dHBz\nOi8vc2VjdGlnby5jb20vQ1BTMAgGBmeBDAECATCBiAYIKwYBBQUHAQEEfDB6MEsG\nCCsGAQUFBzAChj9odHRwOi8vemVyb3NzbC5jcnQuc2VjdGlnby5jb20vWmVyb1NT\nTFJTQURvbWFpblNlY3VyZVNpdGVDQS5jcnQwKwYIKwYBBQUHMAGGH2h0dHA6Ly96\nZXJvc3NsLm9jc3Auc2VjdGlnby5jb20wggEFBgorBgEEAdZ5AgQCBIH2BIHzAPEA\ndwB2/4g/Crb7lVHCYcz1h7o0tKTNuyncaEIKn+ZnTFo6dAAAAYvolDbjAAAEAwBI\nMEYCIQCFgP5bCKtiiTEbqFRU8PXSwiA/oa779377S8pSWg5XAgIhAJvVUlh77DTW\npZ/mHkFlMIl/x/g27Hbbx7VFhjfSkOkwAHYAO1N3dT4tuYBOizBbBv5AO2fYT8P0\nx70ADS1yb+H61BcAAAGL6JQ3tAAABAMARzBFAiAtiM6Vv8tl2Vl/0raDXNFVm9YJ\nJgSe7vpF0stmiZtU2AIhAMwz69J6ThaVtObeLECeyzaWWMcs4qMU4YMmcyc44TPC\nMIGSBgNVHREEgYowgYeCHmVwb2NoLjkwMi4xLmtleXRyYW5zcGFyZW5jeS5jaIJl\nN2QzYjc3MDE4NGI5NTkwOTQ0MTBkM2FkZmJkYzgyMDYuMThmZWVhMTg3MzUxZGQ0\nOWQ4MGM0MWE2MjFjOTlmMzkuMTcwMDQxNDA5MC45MDIuMS5rZXl0cmFuc3BhcmVu\nY3kuY2gwDQYJKoZIhvcNAQEMBQADggIBAAhO48TkzWaEBWB66BRh/HKTTbHfIFy7\n1X+8EeFzxd8kBewdw/ig2o7iafOLWoveEI0u2CqWXgBslM8bKaoHl+y+F/Y2mynv\n20KOLvXztomuWtwKno6XNCmVC7x7x5vfDdrwBx+UvwZq9+VNCHcQIrJ42+awcvrq\n/NAGmSf/+itLzyqKsDBfpufXbLOKDN16Ke9NqrGaxIfvUozuq/6hHwlRFCVePrAP\nyF0NDgGPDLNCcT7l8Okft3/9dXKSmVkYGe94I2nVoMVlb4mUp9huWaAqfNuqpUTf\nPDYaNi58I4U1av6r0AdHBRA/uNu9BxzulOeNE5x2eJfYQAdO+TlpFJbz3rXMyPCw\ndJwxITSe7njLtuW4zXQybE9zH+4ohoEyjqKFAAYLHil/Qk98wYy5OIQuSlNUM4C7\nhjtPcyQlD2xdfmQ0vwyaYUK9ntvF/NMYv2xq5SFakFL8GdOECoQ0E7vk0Y3ndmTX\nTyqiyt0bFx8OlNnjdDiY21jh8FWTcihp3eP49Ls6kr1mrLxYFxEqMIsbRp2mIvVh\necqLNtREf1tSm8Ao9XO+Q0JdiP9MkdlEL+HjdLra18NuDl3Ih4dSdhlrjjSSbbiS\n6vUHHygY7MusGNJvT8A4kim2YDUp63o8XAfr+TmEY7BdrzVseVhAF9jSiEBXFJSD\n442AWEvGdVw2\n-----END CERTIFICATE-----\n\n-----BEGIN CERTIFICATE-----\nMIIG1TCCBL2gAwIBAgIQbFWr29AHksedBwzYEZ7WvzANBgkqhkiG9w0BAQwFADCB\niDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCk5ldyBKZXJzZXkxFDASBgNVBAcTC0pl\ncnNleSBDaXR5MR4wHAYDVQQKExVUaGUgVVNFUlRSVVNUIE5ldHdvcmsxLjAsBgNV\nBAMTJVVTRVJUcnVzdCBSU0EgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkwHhcNMjAw\nMTMwMDAwMDAwWhcNMzAwMTI5MjM1OTU5WjBLMQswCQYDVQQGEwJBVDEQMA4GA1UE\nChMHWmVyb1NTTDEqMCgGA1UEAxMhWmVyb1NTTCBSU0EgRG9tYWluIFNlY3VyZSBT\naXRlIENBMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAhmlzfqO1Mdgj\n4W3dpBPTVBX1AuvcAyG1fl0dUnw/MeueCWzRWTheZ35LVo91kLI3DDVaZKW+TBAs\nJBjEbYmMwcWSTWYCg5334SF0+ctDAsFxsX+rTDh9kSrG/4mp6OShubLaEIUJiZo4\nt873TuSd0Wj5DWt3DtpAG8T35l/v+xrN8ub8PSSoX5Vkgw+jWf4KQtNvUFLDq8mF\nWhUnPL6jHAADXpvs4lTNYwOtx9yQtbpxwSt7QJY1+ICrmRJB6BuKRt/jfDJF9Jsc\nRQVlHIxQdKAJl7oaVnXgDkqtk2qddd3kCDXd74gv813G91z7CjsGyJ93oJIlNS3U\ngFbD6V54JMgZ3rSmotYbz98oZxX7MKbtCm1aJ/q+hTv2YK1yMxrnfcieKmOYBbFD\nhnW5O6RMA703dBK92j6XRN2EttLkQuujZgy+jXRKtaWMIlkNkWJmOiHmErQngHvt\niNkIcjJumq1ddFX4iaTI40a6zgvIBtxFeDs2RfcaH73er7ctNUUqgQT5rFgJhMmF\nx76rQgB5OZUkodb5k2ex7P+Gu4J86bS15094UuYcV09hVeknmTh5Ex9CBKipLS2W\n2wKBakf+aVYnNCU6S0nASqt2xrZpGC1v7v6DhuepyyJtn3qSV2PoBiU5Sql+aARp\nwUibQMGm44gjyNDqDlVp+ShLQlUH9x8CAwEAAaOCAXUwggFxMB8GA1UdIwQYMBaA\nFFN5v1qqK0rPVIDh2JvAnfKyA2bLMB0GA1UdDgQWBBTI2XhootkZaNU9ct5fCj7c\ntYaGpjAOBgNVHQ8BAf8EBAMCAYYwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHSUE\nFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwIgYDVR0gBBswGTANBgsrBgEEAbIxAQIC\nTjAIBgZngQwBAgEwUAYDVR0fBEkwRzBFoEOgQYY/aHR0cDovL2NybC51c2VydHJ1\nc3QuY29tL1VTRVJUcnVzdFJTQUNlcnRpZmljYXRpb25BdXRob3JpdHkuY3JsMHYG\nCCsGAQUFBwEBBGowaDA/BggrBgEFBQcwAoYzaHR0cDovL2NydC51c2VydHJ1c3Qu\nY29tL1VTRVJUcnVzdFJTQUFkZFRydXN0Q0EuY3J0MCUGCCsGAQUFBzABhhlodHRw\nOi8vb2NzcC51c2VydHJ1c3QuY29tMA0GCSqGSIb3DQEBDAUAA4ICAQAVDwoIzQDV\nercT0eYqZjBNJ8VNWwVFlQOtZERqn5iWnEVaLZZdzxlbvz2Fx0ExUNuUEgYkIVM4\nYocKkCQ7hO5noicoq/DrEYH5IuNcuW1I8JJZ9DLuB1fYvIHlZ2JG46iNbVKA3ygA\nEz86RvDQlt2C494qqPVItRjrz9YlJEGT0DrttyApq0YLFDzf+Z1pkMhh7c+7fXeJ\nqmIhfJpduKc8HEQkYQQShen426S3H0JrIAbKcBCiyYFuOhfyvuwVCFDfFvrjADjd\n4jX1uQXd161IyFRbm89s2Oj5oU1wDYz5sx+hoCuh6lSs+/uPuWomIq3y1GDFNafW\n+LsHBU16lQo5Q2yh25laQsKRgyPmMpHJ98edm6y2sHUabASmRHxvGiuwwE25aDU0\n2SAeepyImJ2CzB80YG7WxlynHqNhpE7xfC7PzQlLgmfEHdU+tHFeQazRQnrFkW2W\nkqRGIq7cKRnyypvjPMkjeiV9lRdAM9fSJvsB3svUuu1coIG1xxI1yegoGM4r5QP4\nRGIVvYaiI76C0djoSbQ/dkIUUXQuB8AL5jyH34g3BZaaXyvpmnV4ilppMXVAnAYG\nON51WhJ6W0xNdNJwzYASZYH+tmCWI+N60Gv2NNMGHwMZ7e9bXgzUCZH5FaBFDGR5\nS9VWqHB73Q+OyIVvIbKYcSc2w/aSuFKGSA==\n-----END CERTIFICATE-----",
		"CertificateIssuer": 1,
		"CertificateTime": 1700414090,
		"Domain": "keytransparency.ch",
		"StartEpochID": 376,
		"PrevChainHash": "9a7748fea656753f0c1f7c6fb4fbb49a930694fbb37458550940b7e1c4935b0e"
	}`,
}

var ktProtonAPIResponsesMalicious = map[int]string{
	initStateEpochID: `{
		"Code": 1000,
		"EpochID": 900,
		"TreeHash": "2350e4e54bdb353e05c15828f2742cac5656f44462b902c30fa608e8c787ffc3",
		"ChainHash": "3f1094e44e101eba65f96b3b47fc35ebffd265548a9716a0b80aeb1a8ac17f6c",
		"ClaimedTime": 1700384967,
		"Certificate": "-----BEGIN CERTIFICATE-----\nMIIG9DCCBNygAwIBAgIQIH51HuO6i+yzRbwgiggJVDANBgkqhkiG9w0BAQwFADBL\nMQswCQYDVQQGEwJBVDEQMA4GA1UEChMHWmVyb1NTTDEqMCgGA1UEAxMhWmVyb1NT\nTCBSU0EgRG9tYWluIFNlY3VyZSBTaXRlIENBMB4XDTIzMTExOTAwMDAwMFoXDTI0\nMDIxNzIzNTk1OVowKTEnMCUGA1UEAxMeZXBvY2guOTAwLjEua2V5dHJhbnNwYXJl\nbmN5LmNoMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA38XNImgo1hJm\nrIXnhq09AT3Fdd/VZYkaUnGBkEvpCmr0Bz7tKOTS13YhTJOlGAoDz8FixQ3DISMW\nuHN5jQNeP2Ii/14TT4i9IgnjqIIhmDgGgzGHW4hL1WwBOc/F4C2EiOiaNYisd9ut\nqrsatB44UM8GSxDJcSVZht18TsAktSgDmCvGEYuS4xe5OEaXjZ2L7Rg/9ToPmtax\n5NdfUn0ElkARiMae+9ROihstHZd6K2swfrIKhfJRN+uC5nSjQN87x2zUSyf9EdSN\n/XTzNOEPEHkiD3xZv8Chzq+4juau3VNHitbqZFZjx1p9w3PX7/yJz0ZFUSQnSl6r\n5zrJA/pYRwIDAQABo4IC9DCCAvAwHwYDVR0jBBgwFoAUyNl4aKLZGWjVPXLeXwo+\n3LWGhqYwHQYDVR0OBBYEFDOARJ7+ML+oPJWW9EZSZBkCRv6cMA4GA1UdDwEB/wQE\nAwIFoDAMBgNVHRMBAf8EAjAAMB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcD\nAjBJBgNVHSAEQjBAMDQGCysGAQQBsjEBAgJOMCUwIwYIKwYBBQUHAgEWF2h0dHBz\nOi8vc2VjdGlnby5jb20vQ1BTMAgGBmeBDAECATCBiAYIKwYBBQUHAQEEfDB6MEsG\nCCsGAQUFBzAChj9odHRwOi8vemVyb3NzbC5jcnQuc2VjdGlnby5jb20vWmVyb1NT\nTFJTQURvbWFpblNlY3VyZVNpdGVDQS5jcnQwKwYIKwYBBQUHMAGGH2h0dHA6Ly96\nZXJvc3NsLm9jc3Auc2VjdGlnby5jb20wggEEBgorBgEEAdZ5AgQCBIH1BIHyAPAA\ndgB2/4g/Crb7lVHCYcz1h7o0tKTNuyncaEIKn+ZnTFo6dAAAAYvm1tVJAAAEAwBH\nMEUCIQDtebXbEv05HQBVJwozFunkeay2LVmpFv6ZVeXrcgAuuAIgDATbuJhiq2WT\nIldTZ0tPmNbaRdBan11e9EvGuqoGZ8sAdgA7U3d1Pi25gE6LMFsG/kA7Z9hPw/TH\nvQANLXJv4frUFwAAAYvm1tXkAAAEAwBHMEUCIElN7EQ8+RiXk3+irCX0Cmlln8Jk\n5nQ3Jinl4MPZ9DLDAiEArl2Q83CQDCOj8AslazYvnFoLDPXOD7jeL5qSf5VKzkww\ngZIGA1UdEQSBijCBh4IeZXBvY2guOTAwLjEua2V5dHJhbnNwYXJlbmN5LmNogmUz\nZjEwOTRlNDRlMTAxZWJhNjVmOTZiM2I0N2ZjMzVlYi5mZmQyNjU1NDhhOTcxNmEw\nYjgwYWViMWE4YWMxN2Y2Yy4xNzAwMzg0ODgyLjkwMC4xLmtleXRyYW5zcGFyZW5j\neS5jaDANBgkqhkiG9w0BAQwFAAOCAgEAhgo6cnV7vR3PztHNwA3XvywQmgeKecz+\nyNjPbFM39PYKw/dTluVLjp27CYQpCJ+IHoVbce3D3ONNTzf1SIFbNIpYSJftBNmH\nGaXs7I0D0l8yMOyOcfwM99P2PMUQ2QCYGjTa8Akf07/nHNGYob2klyCUVvB8y2F7\ndQKKM2lszVRvf/0ySxmMRB9DNEx/xPuWon2hkJa3+mWu3hjlF2rVg9rwzCU0N4zS\n8GoUnGgs2cG13+v1oXGlpPxTN+I5JMWRRaIPzYbVX5StaKGHpAamETCrvnAjHRSB\nyy5C8oR0sRBccmWi4Wz/0B02dVljGrwknwBB5XdN2kBloeYngMV+fh0D3lx3j4T6\niNXFWccVAfnSXGOwxqzfdkTe4PMmO3c4v5XiQc4UXv++6bVeLj0SaYXtrl8C7aZB\nUKokSBzTP8WSvvKXSyhZLJd8hYDCT/9D/eV5zeHEQLAGsBxQdy4z251ePMyvTHjU\nVJZu885NljPJ0AdVmSb8PsAHb8qbwfIkBYFvh0GNcc9/plP6YtJgYdysPXIFsyxx\n67MFCv51xlEq/vPdXaX/GYsf2sklez4dUJPa0PdxSMBXrTcV3sxoZYetuqYCkcgZ\n83mxv98kO5bV2l2DXJIUzHI4ZD6zJspdMNWHQOXdOjNJCWyLW4Bw5HR6GPx0DGiF\nhqAjLXaatx4=\n-----END CERTIFICATE-----\n\n-----BEGIN CERTIFICATE-----\nMIIG1TCCBL2gAwIBAgIQbFWr29AHksedBwzYEZ7WvzANBgkqhkiG9w0BAQwFADCB\niDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCk5ldyBKZXJzZXkxFDASBgNVBAcTC0pl\ncnNleSBDaXR5MR4wHAYDVQQKExVUaGUgVVNFUlRSVVNUIE5ldHdvcmsxLjAsBgNV\nBAMTJVVTRVJUcnVzdCBSU0EgQ2VydGlmaWNhdGlvbiBBdXRob3JpdHkwHhcNMjAw\nMTMwMDAwMDAwWhcNMzAwMTI5MjM1OTU5WjBLMQswCQYDVQQGEwJBVDEQMA4GA1UE\nChMHWmVyb1NTTDEqMCgGA1UEAxMhWmVyb1NTTCBSU0EgRG9tYWluIFNlY3VyZSBT\naXRlIENBMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAhmlzfqO1Mdgj\n4W3dpBPTVBX1AuvcAyG1fl0dUnw/MeueCWzRWTheZ35LVo91kLI3DDVaZKW+TBAs\nJBjEbYmMwcWSTWYCg5334SF0+ctDAsFxsX+rTDh9kSrG/4mp6OShubLaEIUJiZo4\nt873TuSd0Wj5DWt3DtpAG8T35l/v+xrN8ub8PSSoX5Vkgw+jWf4KQtNvUFLDq8mF\nWhUnPL6jHAADXpvs4lTNYwOtx9yQtbpxwSt7QJY1+ICrmRJB6BuKRt/jfDJF9Jsc\nRQVlHIxQdKAJl7oaVnXgDkqtk2qddd3kCDXd74gv813G91z7CjsGyJ93oJIlNS3U\ngFbD6V54JMgZ3rSmotYbz98oZxX7MKbtCm1aJ/q+hTv2YK1yMxrnfcieKmOYBbFD\nhnW5O6RMA703dBK92j6XRN2EttLkQuujZgy+jXRKtaWMIlkNkWJmOiHmErQngHvt\niNkIcjJumq1ddFX4iaTI40a6zgvIBtxFeDs2RfcaH73er7ctNUUqgQT5rFgJhMmF\nx76rQgB5OZUkodb5k2ex7P+Gu4J86bS15094UuYcV09hVeknmTh5Ex9CBKipLS2W\n2wKBakf+aVYnNCU6S0nASqt2xrZpGC1v7v6DhuepyyJtn3qSV2PoBiU5Sql+aARp\nwUibQMGm44gjyNDqDlVp+ShLQlUH9x8CAwEAAaOCAXUwggFxMB8GA1UdIwQYMBaA\nFFN5v1qqK0rPVIDh2JvAnfKyA2bLMB0GA1UdDgQWBBTI2XhootkZaNU9ct5fCj7c\ntYaGpjAOBgNVHQ8BAf8EBAMCAYYwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHSUE\nFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwIgYDVR0gBBswGTANBgsrBgEEAbIxAQIC\nTjAIBgZngQwBAgEwUAYDVR0fBEkwRzBFoEOgQYY/aHR0cDovL2NybC51c2VydHJ1\nc3QuY29tL1VTRVJUcnVzdFJTQUNlcnRpZmljYXRpb25BdXRob3JpdHkuY3JsMHYG\nCCsGAQUFBwEBBGowaDA/BggrBgEFBQcwAoYzaHR0cDovL2NydC51c2VydHJ1c3Qu\nY29tL1VTRVJUcnVzdFJTQUFkZFRydXN0Q0EuY3J0MCUGCCsGAQUFBzABhhlodHRw\nOi8vb2NzcC51c2VydHJ1c3QuY29tMA0GCSqGSIb3DQEBDAUAA4ICAQAVDwoIzQDV\nercT0eYqZjBNJ8VNWwVFlQOtZERqn5iWnEVaLZZdzxlbvz2Fx0ExUNuUEgYkIVM4\nYocKkCQ7hO5noicoq/DrEYH5IuNcuW1I8JJZ9DLuB1fYvIHlZ2JG46iNbVKA3ygA\nEz86RvDQlt2C494qqPVItRjrz9YlJEGT0DrttyApq0YLFDzf+Z1pkMhh7c+7fXeJ\nqmIhfJpduKc8HEQkYQQShen426S3H0JrIAbKcBCiyYFuOhfyvuwVCFDfFvrjADjd\n4jX1uQXd161IyFRbm89s2Oj5oU1wDYz5sx+hoCuh6lSs+/uPuWomIq3y1GDFNafW\n+LsHBU16lQo5Q2yh25laQsKRgyPmMpHJ98edm6y2sHUabASmRHxvGiuwwE25aDU0\n2SAeepyImJ2CzB80YG7WxlynHqNhpE7xfC7PzQlLgmfEHdU+tHFeQazRQnrFkW2W\nkqRGIq7cKRnyypvjPMkjeiV9lRdAM9fSJvsB3svUuu1coIG1xxI1yegoGM4r5QP4\nRGIVvYaiI76C0djoSbQ/dkIUUXQuB8AL5jyH34g3BZaaXyvpmnV4ilppMXVAnAYG\nON51WhJ6W0xNdNJwzYASZYH+tmCWI+N60Gv2NNMGHwMZ7e9bXgzUCZH5FaBFDGR5\nS9VWqHB73Q+OyIVvIbKYcSc2w/aSuFKGSA==\n-----END CERTIFICATE-----",
		"CertificateIssuer": 1,
		"CertificateTime": 1700384882,
		"Domain": "keytransparency.ch",
		"StartEpochID": 374,
		"PrevChainHash": "798ddcd63595aa668fe8fa02d2f2a33a492cb695062b6e5d0cfab04ea80597b0"
	}`,
	901: `{
		"Code": 1000,
		"EpochID": 901,
		"TreeHash": "3264ed52b8f4479001f4b138ea6b3c9e15ac77c723f8d34fe16a72a065d9dc63",
		"ChainHash": "9a7848fea656753f0c1f7c6fb4fbb49a930694fbb37458550940b7e1c4935b0e",
		"ClaimedTime": 1700399905,
		"Certificate": "-----BEGIN CERTIFICATE-----\nMIIGczCCBVugAwIBAgISBAwPhfz7C+89YuoHN6b8xHx6MA0GCSqGSIb3DQEBCwUA\nMDIxCzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1MZXQncyBFbmNyeXB0MQswCQYDVQQD\nEwJSMzAeFw0yMzExMTkxMjE4MjRaFw0yNDAyMTcxMjE4MjNaMCkxJzAlBgNVBAMT\nHmVwb2NoLjkwMS4xLmtleXRyYW5zcGFyZW5jeS5jaDCCAiIwDQYJKoZIhvcNAQEB\nBQADggIPADCCAgoCggIBAN2e/vP9EqrRnLMt9+Ch+GzvivuRnB61XmAphJZu40JM\nH0GGwEkSLU9I4JmVQqismnzF6yB1BXO70nc2Kllx8c6dXK0sAB7BPbP8YGv8V/LE\nceSpvD9cJ6RuxbM8x8UH1fvYbv8lVQrUJJBxPNAJNMRSYTiHpDHWBxzv/nYmr7k0\nBMxhW0a1lRf33RH4iYj4sXMBi7UhxWWxWzb0HZXsFH+OZHbpaFIORB7F7mYbnwT7\nJ3zb3ezVO0dfrXkkPnSMXa3bTWREpibOy1i61hxmjeUlyrOydfio0pNHaq/Oit7r\n/CpIlnPEw7y9GfjSewI8lqmGaTFJF8Ucw6Uw2kRH7ndDRsg6CsDCkBHSGt04T4Bi\n0w8pUK/yWnZSGNB27OACig+ylqZUZRC8TjtdvLqirM7sls7SaEi+sGKIio2s0k6y\nvnm4Y8TxX2GD3S8hB9M5DVveS+NVAW7R48Tz8FCin4CI0aOUJpkEv8OKDDdGEbTd\nYm/TLSe3cJNKYY0r+biorV+UJgXC4+KrlXyDTRuqso+L4jI48ZrbQG4vYpTc9H6y\nep1CwopA9naVplvdh8jKMEKkQtnspw7FrGBapcFUXC3/UcokirbYj1JetoOjpCrq\nR5agMfSSHGxKxGSi30cePsJjS3VrG0EXH41FMnO1hCrNmgIxlc8uGygz6hCR9aTd\nAgMBAAGjggKKMIIChjAOBgNVHQ8BAf8EBAMCBaAwHQYDVR0lBBYwFAYIKwYBBQUH\nAwEGCCsGAQUFBwMCMAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFDOQP8M4y8q1kWE5\nk5s1oEKdauyaMB8GA1UdIwQYMBaAFBQusxe3WFbLrlAJQOYfr52LFMLGMFUGCCsG\nAQUFBwEBBEkwRzAhBggrBgEFBQcwAYYVaHR0cDovL3IzLm8ubGVuY3Iub3JnMCIG\nCCsGAQUFBzAChhZodHRwOi8vcjMuaS5sZW5jci5vcmcvMIGSBgNVHREEgYowgYeC\nZTlhNzc0OGZlYTY1Njc1M2YwYzFmN2M2ZmI0ZmJiNDlhLjkzMDY5NGZiYjM3NDU4\nNTUwOTQwYjdlMWM0OTM1YjBlLjE3MDAzOTk4NzcuOTAxLjEua2V5dHJhbnNwYXJl\nbmN5LmNogh5lcG9jaC45MDEuMS5rZXl0cmFuc3BhcmVuY3kuY2gwEwYDVR0gBAww\nCjAIBgZngQwBAgEwggEEBgorBgEEAdZ5AgQCBIH1BIHyAPAAdgA7U3d1Pi25gE6L\nMFsG/kA7Z9hPw/THvQANLXJv4frUFwAAAYvnu3hyAAAEAwBHMEUCIDSkpI0OW1rJ\nOVrNMKJvHMx8s9a/Gtx+09rahBpKadvYAiEA42bRW4vk22hWdm4QzkV45BD4qxfA\n5R344XF0bgL6+f8AdgB2/4g/Crb7lVHCYcz1h7o0tKTNuyncaEIKn+ZnTFo6dAAA\nAYvnu3iwAAAEAwBHMEUCIQCQsH2ekuP+fKeYnXLhUbUPnY+sBtuRrRfJHvJ4ZDHT\n+AIgHMmguyixNFlZzjIhNLt67Tx/hVChGXx7lqsDSrdH1MMwDQYJKoZIhvcNAQEL\nBQADggEBAEIsiNf+5th5X4ODBU9v+nT5wq1WpAj8RMw+ee4nwC2I33/T9WSZbqvT\n5GCfgd/P+yiRL2PCbvtqggoqzjFoptzCszaI723TA/r+vS52u1qD066xrIu5VMiY\ntERELkJfrixmpqHYH7IyjcPcieSLreP8rZGYrbvELb7vzzdJnCJjHy/xPMHssDJF\nsvzAbsXTnRLdikvtzCCeTnxTl5hkR0S1SB0zBSKw3rnhr3Vqkorqy2s4mf9BqyO2\ndd5xJUqk3/fPH73sABo3U8E6iv5NAAt6DvK9Zdpuj/J0+Ey2Z4N1u1AIq0mMf3lr\nHrEijLFG5w8o00/sOfgCWrRnhQy4N54=\n-----END CERTIFICATE-----\n\n-----BEGIN CERTIFICATE-----\nMIIFFjCCAv6gAwIBAgIRAJErCErPDBinU/bWLiWnX1owDQYJKoZIhvcNAQELBQAw\nTzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh\ncmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMjAwOTA0MDAwMDAw\nWhcNMjUwOTE1MTYwMDAwWjAyMQswCQYDVQQGEwJVUzEWMBQGA1UEChMNTGV0J3Mg\nRW5jcnlwdDELMAkGA1UEAxMCUjMwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK\nAoIBAQC7AhUozPaglNMPEuyNVZLD+ILxmaZ6QoinXSaqtSu5xUyxr45r+XXIo9cP\nR5QUVTVXjJ6oojkZ9YI8QqlObvU7wy7bjcCwXPNZOOftz2nwWgsbvsCUJCWH+jdx\nsxPnHKzhm+/b5DtFUkWWqcFTzjTIUu61ru2P3mBw4qVUq7ZtDpelQDRrK9O8Zutm\nNHz6a4uPVymZ+DAXXbpyb/uBxa3Shlg9F8fnCbvxK/eG3MHacV3URuPMrSXBiLxg\nZ3Vms/EY96Jc5lP/Ooi2R6X/ExjqmAl3P51T+c8B5fWmcBcUr2Ok/5mzk53cU6cG\n/kiFHaFpriV1uxPMUgP17VGhi9sVAgMBAAGjggEIMIIBBDAOBgNVHQ8BAf8EBAMC\nAYYwHQYDVR0lBBYwFAYIKwYBBQUHAwIGCCsGAQUFBwMBMBIGA1UdEwEB/wQIMAYB\nAf8CAQAwHQYDVR0OBBYEFBQusxe3WFbLrlAJQOYfr52LFMLGMB8GA1UdIwQYMBaA\nFHm0WeZ7tuXkAXOACIjIGlj26ZtuMDIGCCsGAQUFBwEBBCYwJDAiBggrBgEFBQcw\nAoYWaHR0cDovL3gxLmkubGVuY3Iub3JnLzAnBgNVHR8EIDAeMBygGqAYhhZodHRw\nOi8veDEuYy5sZW5jci5vcmcvMCIGA1UdIAQbMBkwCAYGZ4EMAQIBMA0GCysGAQQB\ngt8TAQEBMA0GCSqGSIb3DQEBCwUAA4ICAQCFyk5HPqP3hUSFvNVneLKYY611TR6W\nPTNlclQtgaDqw+34IL9fzLdwALduO/ZelN7kIJ+m74uyA+eitRY8kc607TkC53wl\nikfmZW4/RvTZ8M6UK+5UzhK8jCdLuMGYL6KvzXGRSgi3yLgjewQtCPkIVz6D2QQz\nCkcheAmCJ8MqyJu5zlzyZMjAvnnAT45tRAxekrsu94sQ4egdRCnbWSDtY7kh+BIm\nlJNXoB1lBMEKIq4QDUOXoRgffuDghje1WrG9ML+Hbisq/yFOGwXD9RiX8F6sw6W4\navAuvDszue5L3sz85K+EC4Y/wFVDNvZo4TYXao6Z0f+lQKc0t8DQYzk1OXVu8rp2\nyJMC6alLbBfODALZvYH7n7do1AZls4I9d1P4jnkDrQoxB3UqQ9hVl3LEKQ73xF1O\nyK5GhDDX8oVfGKF5u+decIsH4YaTw7mP3GFxJSqv3+0lUFJoi5Lc5da149p90Ids\nhCExroL1+7mryIkXPeFM5TgO9r0rvZaBFOvV2z0gp35Z0+L4WPlbuEjN/lxPFin+\nHlUjr8gRsI3qfJOQFy/9rKIJR0Y/8Omwt/8oTWgy1mdeHmmjk7j1nYsvC9JSQ6Zv\nMldlTTKB3zhThV1+XWYp6rjd5JW1zbVWEkLNxE7GJThEUG3szgBVGP7pSWTUTsqX\nnLRbwHOoq7hHwg==\n-----END CERTIFICATE-----\n\n-----BEGIN CERTIFICATE-----\nMIIFYDCCBEigAwIBAgIQQAF3ITfU6UK47naqPGQKtzANBgkqhkiG9w0BAQsFADA/\nMSQwIgYDVQQKExtEaWdpdGFsIFNpZ25hdHVyZSBUcnVzdCBDby4xFzAVBgNVBAMT\nDkRTVCBSb290IENBIFgzMB4XDTIxMDEyMDE5MTQwM1oXDTI0MDkzMDE4MTQwM1ow\nTzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh\ncmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwggIiMA0GCSqGSIb3DQEB\nAQUAA4ICDwAwggIKAoICAQCt6CRz9BQ385ueK1coHIe+3LffOJCMbjzmV6B493XC\nov71am72AE8o295ohmxEk7axY/0UEmu/H9LqMZshftEzPLpI9d1537O4/xLxIZpL\nwYqGcWlKZmZsj348cL+tKSIG8+TA5oCu4kuPt5l+lAOf00eXfJlII1PoOK5PCm+D\nLtFJV4yAdLbaL9A4jXsDcCEbdfIwPPqPrt3aY6vrFk/CjhFLfs8L6P+1dy70sntK\n4EwSJQxwjQMpoOFTJOwT2e4ZvxCzSow/iaNhUd6shweU9GNx7C7ib1uYgeGJXDR5\nbHbvO5BieebbpJovJsXQEOEO3tkQjhb7t/eo98flAgeYjzYIlefiN5YNNnWe+w5y\nsR2bvAP5SQXYgd0FtCrWQemsAXaVCg/Y39W9Eh81LygXbNKYwagJZHduRze6zqxZ\nXmidf3LWicUGQSk+WT7dJvUkyRGnWqNMQB9GoZm1pzpRboY7nn1ypxIFeFntPlF4\nFQsDj43QLwWyPntKHEtzBRL8xurgUBN8Q5N0s8p0544fAQjQMNRbcTa0B7rBMDBc\nSLeCO5imfWCKoqMpgsy6vYMEG6KDA0Gh1gXxG8K28Kh8hjtGqEgqiNx2mna/H2ql\nPRmP6zjzZN7IKw0KKP/32+IVQtQi0Cdd4Xn+GOdwiK1O5tmLOsbdJ1Fu/7xk9TND\nTwIDAQABo4IBRjCCAUIwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYw\nSwYIKwYBBQUHAQEEPzA9MDsGCCsGAQUFBzAChi9odHRwOi8vYXBwcy5pZGVudHJ1\nc3QuY29tL3Jvb3RzL2RzdHJvb3RjYXgzLnA3YzAfBgNVHSMEGDAWgBTEp7Gkeyxx\n+tvhS5B1/8QVYIWJEDBUBgNVHSAETTBLMAgGBmeBDAECATA/BgsrBgEEAYLfEwEB\nATAwMC4GCCsGAQUFBwIBFiJodHRwOi8vY3BzLnJvb3QteDEubGV0c2VuY3J5cHQu\nb3JnMDwGA1UdHwQ1MDMwMaAvoC2GK2h0dHA6Ly9jcmwuaWRlbnRydXN0LmNvbS9E\nU1RST09UQ0FYM0NSTC5jcmwwHQYDVR0OBBYEFHm0WeZ7tuXkAXOACIjIGlj26Ztu\nMA0GCSqGSIb3DQEBCwUAA4IBAQAKcwBslm7/DlLQrt2M51oGrS+o44+/yQoDFVDC\n5WxCu2+b9LRPwkSICHXM6webFGJueN7sJ7o5XPWioW5WlHAQU7G75K/QosMrAdSW\n9MUgNTP52GE24HGNtLi1qoJFlcDyqSMo59ahy2cI2qBDLKobkx/J3vWraV0T9VuG\nWCLKTVXkcGdtwlfFRjlBz4pYg1htmf5X6DYO8A4jqv2Il9DjXA6USbW1FzXSLr9O\nhe8Y4IWS6wY7bCkjCWDcRQJMEhg76fsO3txE+FiYruq9RUWhiF1myv4Q6W+CyBFC\nDfvp7OOGAN6dEOM4+qR9sdjoSYKEBpsr6GtPAQw4dy753ec5\n-----END CERTIFICATE-----",
		"CertificateIssuer": 0,
		"CertificateTime": 1700399877,
		"Domain": "keytransparency.ch",
		"StartEpochID": 375,
		"PrevChainHash": "3f1094e44e101eba65f96b3b47fc35ebffd265548a9716a0b80aeb1a8ac17f6c"
	}`,
}

type testNotifierCollector struct {
	t      *testing.T
	errors []error
}

func (n *testNotifierCollector) Notify(_ *auditor.State, err error) error {
	n.errors = append(n.errors, err)
	return nil
}

func getFreePort() (port int, err error) {
	var a *net.TCPAddr
	if a, err = net.ResolveTCPAddr("tcp", "localhost:0"); err == nil {
		var l *net.TCPListener
		if l, err = net.ListenTCP("tcp", a); err == nil {
			defer l.Close()
			return l.Addr().(*net.TCPAddr).Port, nil
		}
	}
	return
}

func setup(tearDownInfo chan error, config *Config, apiResponses map[int]string) (ctxCancel context.CancelFunc) {
	var ctx context.Context
	ctx, ctxCancel = context.WithCancel(context.Background())
	go func() {
		client, server := ktproton.GetMockClientWithResponses(apiResponses)
		defer server.Close()
		err := run(ctx, config, client)
		tearDownInfo <- err
	}()
	time.Sleep(1 * time.Second)
	return ctxCancel
}

func shutdown(t *testing.T, ctxCancel context.CancelFunc, tearDownInfo <-chan error) {
	ctxCancel()
	err := <-tearDownInfo
	if err != nil {
		t.Fatal(err)
	}
}

func createMaliciousCert() ([]byte, error) {
	maliciousCert := &x509.Certificate{
		SerialNumber: big.NewInt(2019),
		Subject: pkix.Name{
			CommonName: "epoch.901.1.keytransparency.ch",
		},
		Extensions:            []pkix.Extension{},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		DNSNames:              []string{"epoch.901.1.keytransparency.ch", "550df5ac82fc7b65fedb6119b56f77dc.cf0a92b06738bfacb4637b5ac586e28c.1702458312.901.1.keytransparency.ch"},
		BasicConstraintsValid: true,
	}
	caPrivKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, err
	}
	caBytes, err := x509.CreateCertificate(rand.Reader, maliciousCert, maliciousCert, &caPrivKey.PublicKey, caPrivKey)
	if err != nil {
		return nil, err
	}
	block := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caBytes,
	}
	return pem.EncodeToMemory(block), nil
}

func notifyNewTestCertificate(client *CertObserverClient, epochID int) error {
	cert, err := os.ReadFile(fmt.Sprintf("testdata/cert_%d.cert", epochID))
	if err != nil {
		return err
	}
	err = client.PostCertificate(&NewCertificateReceived{
		Origin:      "test",
		Certificate: string(cert),
	})
	if err != nil {
		return err
	}
	return nil
}

func performCertificateNotification(t *testing.T, client *CertObserverClient, stateStore *auditor.DirectoryStateStore, epochID int) *auditor.State {
	if err := notifyNewTestCertificate(client, epochID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(waitingTimeMilliseconds * time.Millisecond)
	state, err := stateStore.LoadState(epochID)
	if err != nil {
		t.Fatal(err)
	}
	if state == nil || state.EpochID != epochID {
		t.Fatalf("server did not create state for epoch %d", epochID)
	}
	return state
}

func testInitialState(t *testing.T, client *CertObserverClient, stateStore *auditor.DirectoryStateStore) {
	state := performCertificateNotification(t, client, stateStore, initStateEpochID)
	if len(state.CtCertificates) != 1 {
		t.Fatalf("initial state should have one verified certificate, got: %d", len(state.CtCertificates))
	}
	if len(state.UnverifiedCertificates) != 0 {
		t.Fatalf("initial state should have no unverified certificates, got: %d", len(state.UnverifiedCertificates))
	}
	if len(state.Errors) != 0 {
		t.Fatalf("initial state should not have any errors, got: %d", len(state.Errors))
	}
	if !state.FirstVerifiedEpoch {
		t.Fatalf("initial state is not marked as the initial verified state")
	}
}

func testSkipState(t *testing.T, client *CertObserverClient, stateStore *auditor.DirectoryStateStore) {
	state := performCertificateNotification(t, client, stateStore, skipStateEpochID)
	if len(state.CtCertificates) != 0 {
		t.Fatalf("skipped state should not have any verified certificates, got: %d", len(state.CtCertificates))
	}
	if len(state.UnverifiedCertificates) != 1 {
		t.Fatalf("skipped state should have one unverified certificates, got: %d", len(state.UnverifiedCertificates))
	}
	if len(state.Errors) != 0 {
		t.Fatalf("skipped state should not have any errors, got: %d", len(state.Errors))
	}
	if state.FirstVerifiedEpoch {
		t.Fatalf("skipped state is not the initital state")
	}
	if state.Verified {
		t.Fatalf("skipped state should not be verified")
	}
}

func testCompleteStateRow(t *testing.T, client *CertObserverClient, stateStore *auditor.DirectoryStateStore) {
	state := performCertificateNotification(t, client, stateStore, completeStateEpochID)
	if len(state.CtCertificates) != 1 {
		t.Fatalf("row complete state should have one verified certificate, got: %d", len(state.CtCertificates))
	}
	if len(state.UnverifiedCertificates) != 0 {
		t.Fatalf("row complete state should have no unverified certificates, got: %d", len(state.UnverifiedCertificates))
	}
	if len(state.Errors) != 0 {
		t.Fatalf("row complete state should not have any errors, got: %d", len(state.Errors))
	}
	if state.FirstVerifiedEpoch {
		t.Fatalf("row complete state is not the initital state")
	}

	nextState, err := stateStore.LoadState(completeStateEpochID + 1)
	if err != nil {
		t.Fatal(err)
	}
	if nextState == nil || nextState.EpochID != completeStateEpochID+1 {
		t.Fatalf("server did not create state for epoch %d", completeStateEpochID+1)
	}
	if !nextState.Verified {
		t.Fatalf("all states should be verified")
	}
	if !nextState.Verified {
		t.Fatalf("all states should be verified")
	}
	if len(nextState.CtCertificates) != 1 {
		t.Fatalf("all states should have one verified certificate, got: %d", len(nextState.CtCertificates))
	}
	if len(state.UnverifiedCertificates) != 0 {
		t.Fatalf("all states should have no unverified certificates, got: %d", len(nextState.UnverifiedCertificates))
	}
}

func TestServerRun(t *testing.T) {
	tearDownInfo := make(chan error)
	stateDir := t.TempDir()
	testPort, err := getFreePort()
	if err != nil {
		t.Fatal(err)
	}
	notifier := testNotifierCollector{t, nil}
	config := &Config{
		StateDirectoryPath: stateDir,
		Port:               testPort,
		VerifyTree:         false,
		KtBaseDomain:       "keytransparency.ch",
		KTVersion:          1,
		Notifiers:          auditor.CreateNotifiers(&notifier),
	}
	ctxCancel := setup(tearDownInfo, config, ktProtonAPIResponses)
	defer shutdown(t, ctxCancel, tearDownInfo)

	stateStore := auditor.NewDirectoryStateStore(stateDir)
	serverURL := fmt.Sprintf("http://localhost:%d", testPort)
	observerClient := NewCertObserverClient(serverURL)

	testInitialState(t, observerClient, stateStore)
	testSkipState(t, observerClient, stateStore)
	testCompleteStateRow(t, observerClient, stateStore)

	if len(notifier.errors) > 1 {
		t.Fatalf("should not receive any error notification")
	}
}

func TestServerRunErrorMaliciousProtonAPI(t *testing.T) {
	tearDownInfo := make(chan error)
	stateDir := t.TempDir()
	testPort, err := getFreePort()
	if err != nil {
		t.Fatal(err)
	}
	notifier := testNotifierCollector{t, nil}
	config := &Config{
		StateDirectoryPath: stateDir,
		Port:               testPort,
		VerifyTree:         false,
		KtBaseDomain:       "keytransparency.ch",
		KTVersion:          1,
		Notifiers:          auditor.CreateNotifiers(&notifier),
	}
	ctxCancel := setup(tearDownInfo, config, ktProtonAPIResponsesMalicious)
	defer shutdown(t, ctxCancel, tearDownInfo)

	stateStore := auditor.NewDirectoryStateStore(stateDir)
	serverURL := fmt.Sprintf("http://localhost:%d", testPort)
	observerClient := NewCertObserverClient(serverURL)

	testInitialState(t, observerClient, stateStore)
	state := performCertificateNotification(t, observerClient, stateStore, 901)
	if len(state.Errors) < 1 {
		t.Fatalf("an error must be present")
	}
	if state.Errors[0].ErrorType != auditor.StateErrorTypeInvalidEpoch {
		t.Fatalf("the error has the wrong type, want: %s, got: %s", auditor.StateErrorTypeInvalidEpoch, state.Errors[0].ErrorType)
	}
	if len(notifier.errors) == 0 {
		t.Fatalf("notifier should receive error but got none")
	}
	if err, ok := notifier.errors[0].(*auditor.ErrInvalidEpoch); !ok {
		t.Fatalf("expected invalid epoch error, got %v", err)
	}
}

func TestServerRunErrorMaliciousCertificate(t *testing.T) {
	tearDownInfo := make(chan error)
	stateDir := t.TempDir()
	testPort, err := getFreePort()
	if err != nil {
		t.Fatal(err)
	}
	notifier := testNotifierCollector{t, nil}
	config := &Config{
		StateDirectoryPath: stateDir,
		Port:               testPort,
		VerifyTree:         false,
		KtBaseDomain:       "keytransparency.ch",
		KTVersion:          1,
		Notifiers:          auditor.CreateNotifiers(&notifier),
	}
	ctxCancel := setup(tearDownInfo, config, ktProtonAPIResponses)
	defer shutdown(t, ctxCancel, tearDownInfo)

	stateStore := auditor.NewDirectoryStateStore(stateDir)
	serverURL := fmt.Sprintf("http://localhost:%d", testPort)
	observerClient := NewCertObserverClient(serverURL)

	testInitialState(t, observerClient, stateStore)
	maliciousCer, err := createMaliciousCert()
	if err != nil {
		t.Fatal(err)
	}
	err = observerClient.PostCertificate(&NewCertificateReceived{
		Origin:      "test",
		Certificate: string(maliciousCer),
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(waitingTimeMilliseconds * time.Millisecond)

	state, err := stateStore.LoadState(901)
	if err != nil {
		t.Fatal(err)
	}
	if state == nil || state.EpochID != 901 {
		t.Fatalf("server did not create state for epoch %d", 901)
	}

	if len(state.Errors) < 1 {
		t.Fatalf("an error must be present")
	}
	if state.Errors[0].ErrorType != auditor.StateErrorTypeInvalidCtCertificate {
		t.Fatalf("the error has the wrong type, want: %s, got: %s", auditor.StateErrorTypeInvalidEpoch, state.Errors[0].ErrorType)
	}
	if len(notifier.errors) == 0 {
		t.Fatalf("notifier should receive error but got none")
	}
	if err, ok := notifier.errors[0].(*auditor.ErrNonMatchingCertificate); !ok {
		t.Fatalf("expected non matching certificate error, got %v", err)
	}
}
