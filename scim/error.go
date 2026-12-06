package scim

import (
	"net/http"
	"strconv"
)

// Error is a SCIM error response (RFC 7644 §3.12). A Directory returns
// one to choose the response; an application writes one with WriteError,
// for example when authentication fails.
type Error struct {
	Status int    // HTTP status
	Type   string // scimType; empty for none
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return "scim: " + http.StatusText(e.Status)
	}
	return "scim: " + e.Detail
}

// PreconditionFailed is the error of a Conditional write whose version
// is not the stored one (412).
func PreconditionFailed() *Error {
	return &Error{Status: http.StatusPreconditionFailed, Detail: "version mismatch"}
}

// scimType values (RFC 7644 §3.12). The package itself reports only some of
// them; the rest are public for Directory implementations to return in an
// Error, so the unused-constant inspection does not apply.
//
//goland:noinspection GoUnusedConst
const (
	TypeInvalidFilter = "invalidFilter"
	TypeTooMany       = "tooMany"
	TypeUniqueness    = "uniqueness"
	TypeMutability    = "mutability"
	TypeInvalidSyntax = "invalidSyntax"
	TypeInvalidPath   = "invalidPath"
	TypeNoTarget      = "noTarget"
	TypeInvalidValue  = "invalidValue"
	TypeSensitive     = "sensitive"
)

type errBody struct {
	Schemas  []string `json:"schemas"`
	Status   string   `json:"status"`
	ScimType string   `json:"scimType,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

// WriteError writes e as a SCIM error response; a Status that is not
// an HTTP error status is written as 500.
func WriteError(w http.ResponseWriter, e *Error) {
	if e.Status < 400 || e.Status > 599 {
		e = &Error{Status: http.StatusInternalServerError, Type: e.Type, Detail: e.Detail}
	}
	writeJSON(w, e.Status, errBody{Schemas: []string{SchemaError}, Status: strconv.Itoa(e.Status), ScimType: e.Type, Detail: e.Detail})
}

func fail(w http.ResponseWriter, status int, typ, detail string) {
	WriteError(w, &Error{Status: status, Type: typ, Detail: detail})
}
