package scim_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/djylb/idpx/scim"
	"github.com/djylb/idpx/scim/scimtest"
)

// A company directory creates a user in your application. scimtest.Directory
// stands in for your own user table.
func Example() {
	users := &scimtest.Directory{}
	mux := http.NewServeMux()
	// In a real program, check the bearer token of the caller first.
	mux.Handle("/scim/", http.StripPrefix("/scim", &scim.Server{
		Directory: users,
		Base:      "https://app.example/scim",
	}))

	// What the company directory sends:
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/scim/Users", strings.NewReader(`{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName": "alice",
		"active": true
	}`))
	r.Header.Set("Content-Type", scim.ContentType)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	fmt.Println(w.Code)

	page, err := users.FindUsers(context.Background(), scim.UserQuery{UserName: "alice"})
	if err != nil {
		panic(err)
	}
	fmt.Println(page.Users[0].UserName, page.Users[0].Active)
	// Output:
	// 201
	// alice true
}
