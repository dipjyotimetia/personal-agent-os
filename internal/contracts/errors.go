package contracts

import (
	"errors"
	"net/http"
)

// ErrorCode is a contracts.md "Error contract" code.
type ErrorCode string

const (
	CodeInvalid         ErrorCode = "INVALID"
	CodeUnauthenticated ErrorCode = "UNAUTHENTICATED"
	CodeForbidden       ErrorCode = "FORBIDDEN"
	CodeNotFound        ErrorCode = "NOT_FOUND"
	CodeConflict        ErrorCode = "CONFLICT"
	CodeExpired         ErrorCode = "EXPIRED"
	CodeHalted          ErrorCode = "HALTED"
	CodeBudgetExceeded  ErrorCode = "BUDGET_EXCEEDED"
	CodeRetryable       ErrorCode = "RETRYABLE"
	CodeUnavailable     ErrorCode = "UNAVAILABLE"
)

// OutcomeUnknownEffect is the durable action outcome for an external effect
// whose result is unknown. It is deliberately NOT an ErrorCode: it is
// returned inside the action representation (PA-06), never as a DomainError,
// and must never trigger automatic retry or be inferred as success (INV-05).
const OutcomeUnknownEffect = "UNKNOWN_EFFECT"

var errorStatus = map[ErrorCode]int{
	CodeInvalid:         http.StatusBadRequest,
	CodeUnauthenticated: http.StatusUnauthorized,
	CodeForbidden:       http.StatusForbidden,
	CodeNotFound:        http.StatusNotFound,
	CodeConflict:        http.StatusConflict,
	CodeExpired:         http.StatusGone,
	CodeHalted:          http.StatusLocked,
	CodeBudgetExceeded:  http.StatusTooManyRequests,
	CodeRetryable:       http.StatusServiceUnavailable,
	CodeUnavailable:     http.StatusServiceUnavailable,
}

// AllErrorCodes lists every valid ErrorCode.
func AllErrorCodes() []ErrorCode {
	return []ErrorCode{CodeInvalid, CodeUnauthenticated, CodeForbidden, CodeNotFound, CodeConflict,
		CodeExpired, CodeHalted, CodeBudgetExceeded, CodeRetryable, CodeUnavailable}
}

func (c ErrorCode) Valid() bool                  { return enumValid(c, AllErrorCodes()) }
func (c ErrorCode) MarshalText() ([]byte, error) { return enumMarshal(c, AllErrorCodes()) }
func (c *ErrorCode) UnmarshalText(b []byte) error {
	v, err := enumParse(b, AllErrorCodes())
	if err == nil {
		*c = v
	}
	return err
}

// HTTPStatus maps the code to its HTTP status; unknown codes map to 500 so
// that they are never mistaken for a client or success condition.
func (c ErrorCode) HTTPStatus() int {
	if s, ok := errorStatus[c]; ok {
		return s
	}
	return http.StatusInternalServerError
}

// DomainError is the only error shape that crosses a trust boundary. It
// carries no cause, payload or internal detail; Error() exposes only the code
// and SafeMessage. Retryable is advisory transport information only: it is
// never proof that a mutation did not occur.
type DomainError struct {
	Code          ErrorCode `json:"code"`
	Retryable     bool      `json:"retryable"`
	CorrelationID UUID      `json:"correlation_id"`
	SafeMessage   string    `json:"safe_message"`
}

// NewError returns a DomainError. Retryable defaults to true only for
// RETRYABLE; UNAVAILABLE retry decisions belong to callers with evidence.
func NewError(code ErrorCode, safeMessage string) *DomainError {
	return &DomainError{Code: code, Retryable: code == CodeRetryable, SafeMessage: safeMessage}
}

// WithCorrelation returns a copy carrying the correlation ID.
func (e *DomainError) WithCorrelation(id UUID) *DomainError {
	c := *e
	c.CorrelationID = id
	return &c
}

func (e *DomainError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.SafeMessage == "" {
		return string(e.Code)
	}
	return string(e.Code) + ": " + e.SafeMessage
}

// HTTPStatus returns the HTTP status of the error code.
func (e *DomainError) HTTPStatus() int { return e.Code.HTTPStatus() }

// Is matches another *DomainError by code, so errors.Is(err, NewError(CodeHalted, "")) works.
func (e *DomainError) Is(target error) bool {
	var t *DomainError
	if errors.As(target, &t) {
		return t != nil && e.Code == t.Code
	}
	return false
}

// Validate rejects unknown codes and a zero correlation ID (required on the
// wire for audit correlation).
func (e DomainError) Validate() error {
	if !e.Code.Valid() || e.CorrelationID.Validate() != nil {
		return ErrInvalidEnum
	}
	return nil
}

// CodeOf returns the ErrorCode of err if it wraps a *DomainError, else
// UNAVAILABLE (fail closed: an unclassified error is never success).
func CodeOf(err error) ErrorCode {
	var de *DomainError
	if errors.As(err, &de) && de != nil && de.Code.Valid() {
		return de.Code
	}
	return CodeUnavailable
}
