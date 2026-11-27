package oidc

import (
	"encoding/json"
	"testing"
)

// TestClaimsKeepNumbers: a numeric claim keeps every digit (a float64
// would round 12345678901234567891).
func TestClaimsKeepNumbers(t *testing.T) {
	src := []byte(`{"sub":"s","uid":12345678901234567891,"groups":["a"]}`)
	cl, err := claims(func(v any) error { return json.Unmarshal(src, v) })
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := cl["uid"].(json.Number); !ok || n.String() != "12345678901234567891" {
		t.Fatalf("uid = %#v", cl["uid"])
	}
	if _, err := claims(func(v any) error { return json.Unmarshal([]byte(`[1]`), v) }); err == nil {
		t.Fatal("a non-object claim set decoded")
	}
}
