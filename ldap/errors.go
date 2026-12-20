package ldap

import "errors"

// CodeError is a directory failure that can be matched with errors.Is.
type CodeError string

func (c CodeError) Error() string { return string(c) }

// Directory failure codes.
const (
	ErrDialFailed             CodeError = "dial_failed"
	ErrDialTimeout            CodeError = "dial_timeout"
	ErrEndpointPolicy         CodeError = "endpoint_policy"
	ErrTLSFailed              CodeError = "tls_failed"
	ErrStartTLSFailed         CodeError = "starttls_failed"
	ErrServiceCredentials     CodeError = "service_credentials"
	ErrUserCredentials        CodeError = "user_credentials"
	ErrEmptyBind              CodeError = "empty_credentials"
	ErrUserNotFound           CodeError = "user_not_found"
	ErrAmbiguousUser          CodeError = "ambiguous_user"
	ErrInvalidSubject         CodeError = "invalid_subject"
	ErrMissingUserAttributes  CodeError = "missing_user_attributes"
	ErrMissingMemberAttribute CodeError = "missing_member_attribute"
	ErrInvalidGroupDN         CodeError = "invalid_group_dn"
	ErrIncompleteMembership   CodeError = "incomplete_membership"
	ErrDuplicateIdentity      CodeError = "duplicate_identity"
	ErrDirectoryChanged       CodeError = "directory_changed"
	ErrReferral               CodeError = "referral"
	ErrIncompletePaging       CodeError = "incomplete_paging"
	ErrSearchLimit            CodeError = "search_limit"
	ErrBaseNotFound           CodeError = "base_not_found"
	ErrInsufficientAccess     CodeError = "insufficient_access"
	ErrRequestTimeout         CodeError = "request_timeout"
	ErrDirectoryResponse      CodeError = "directory_response"
	ErrDirectoryUnavailable   CodeError = "directory_unavailable"
	ErrInvalidCA              CodeError = "invalid_ca"
)

// Error describes a directory failure. Endpoint is set for connection
// failures after a destination is selected. Error omits provider diagnostics.
type Error struct {
	Code     CodeError
	Endpoint Endpoint
	cause    error
}

func (e *Error) Error() string { return "ldap: " + string(e.Code) }

// Is matches a directory failure code.
func (e *Error) Is(target error) bool { return target == e.Code }
func (e *Error) Unwrap() error        { return e.cause }

func failure(code CodeError, kind, cause error) *Error {
	return &Error{Code: code, cause: errors.Join(kind, cause)}
}
