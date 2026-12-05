package oidc_test

import (
	"encoding/json"
	"testing"

	"github.com/djylb/idpx/oidc"
)

// TestClaimsKeepNumbers: a numeric claim keeps every digit (a float64
// would round 12345678901234567891).
func TestClaimsKeepNumbers(t *testing.T) {
	t.Parallel()
	src := []byte(`{"sub":"s","uid":12345678901234567891,"groups":["a"]}`)
	cl, err := oidc.ClaimsForTest(func(v any) error { return json.Unmarshal(src, v) })
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := cl["uid"].(json.Number); !ok || n.String() != "12345678901234567891" {
		t.Fatalf("uid = %#v", cl["uid"])
	}
	if _, err := oidc.ClaimsForTest(func(v any) error { return json.Unmarshal([]byte(`[1]`), v) }); err == nil {
		t.Fatal("a non-object claim set decoded")
	}
}
