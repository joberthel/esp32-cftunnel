/*
 * Throw-away TLS identity for test/fake_edge_test.c: a self-signed ECDSA P-256 certificate for h2.cftunnel.com
 * (CA:TRUE, valid 2020..2126) and its private key. It protects nothing: it only lets the fake edge talk TLS to the
 * library under test, which gets it as its trust anchor. Never used outside the tests.
 */
#pragma once

static const char FAKE_EDGE_CERT_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBeDCCAR2gAwIBAgIUGP58fZ2rtwSje3cf28XPwKV5mlMwCgYIKoZIzj0EAwIw\n"
    "GjEYMBYGA1UEAwwPaDIuY2Z0dW5uZWwuY29tMCAXDTIwMDEwMTAwMDAwMFoYDzIx\n"
    "MjYxMTE5MjAyOTQ5WjAaMRgwFgYDVQQDDA9oMi5jZnR1bm5lbC5jb20wWTATBgcq\n"
    "hkjOPQIBBggqhkjOPQMBBwNCAAQFuj2ebw2H5Fx3LQlhlwv0kFExlLku7iWzwNHE\n"
    "NlWUGTNSkG8SbcQ4+nnubcR1mv9CzJnQU39VS4aBp7wv2tiPoz8wPTAaBgNVHREE\n"
    "EzARgg9oMi5jZnR1bm5lbC5jb20wDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8E\n"
    "BAMCAoQwCgYIKoZIzj0EAwIDSQAwRgIhAMYaEKgaVjhIHsgtknurNmlMWFvZbe2W\n"
    "n+obT3DzDkpAAiEA9xyffzQI0pUgCTjeL8r563Ykpkdk/g8gdc8SNH31si0=\n"
    "-----END CERTIFICATE-----\n";

static const char FAKE_EDGE_KEY_PEM[] =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIL/akx4WzRWoVzNeoSDUetM/rCz5IYxK4+BnpTY978guoAoGCCqGSM49\n"
    "AwEHoUQDQgAEBbo9nm8Nh+Rcdy0JYZcL9JBRMZS5Lu4ls8DRxDZVlBkzUpBvEm3E\n"
    "OPp57m3EdZr/QsyZ0FN/VUuGgae8L9rYjw==\n"
    "-----END EC PRIVATE KEY-----\n";
