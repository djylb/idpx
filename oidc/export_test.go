package oidc

import (
	"io"
	"time"
)

const TestEventLogout = eventLogout

func CacheTTLForTest(value string, low, high time.Duration) time.Duration {
	return cacheTTL(value, low, high)
}

func ClaimsForTest(get func(any) error) (map[string]any, error) {
	return claims(get)
}

func NewTestBoundedBody(body io.ReadCloser, remaining int64) *boundedBody {
	return &boundedBody{rc: body, remaining: remaining}
}
