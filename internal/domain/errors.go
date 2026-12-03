package domain

import (
	"errors"
	"fmt"
	"net/http"
)

// Sentinel error kinds for errors.Is matching across service boundaries.
var (
	ErrNotFound        = errors.New("not found")
	ErrInvalidArgument = errors.New("invalid argument")
	ErrConflict        = errors.New("conflict")
	ErrUnauthorized    = errors.New("unauthorized")
	ErrForbidden       = errors.New("forbidden")
	ErrRateLimited     = errors.New("rate limited")
	ErrPolicyViolation = errors.New("policy violation")
	ErrUnsupportedHAL  = errors.New("unsupported hardware abstraction")
	ErrSMDP            = errors.New("smdp error")
	ErrAPDU            = errors.New("apdu error")
	ErrUnavailable     = errors.New("service unavailable")
	ErrInternal        = errors.New("internal error")
)

// ErrorCode is a machine-readable error identifier serialized in JSON API responses.
type ErrorCode string

const (
	CodeNotFound             ErrorCode = "NOT_FOUND"
	CodeInvalidArgument      ErrorCode = "INVALID_ARGUMENT"
	CodeConflict             ErrorCode = "CONFLICT"
	CodeUnauthorized         ErrorCode = "UNAUTHORIZED"
	CodeForbidden            ErrorCode = "FORBIDDEN"
	CodeRateLimited          ErrorCode = "RATE_LIMITED"
	CodePolicyViolation      ErrorCode = "POLICY_VIOLATION"
	CodePPRDisallowed        ErrorCode = "PPR_DISALLOWED"
	CodeConfirmationRequired ErrorCode = "CONFIRMATION_REQUIRED"
	CodeUnsupportedHAL       ErrorCode = "UNSUPPORTED_HAL"
	CodeHALVoicePathIsolated ErrorCode = "HAL_VOICE_PATH_ISOLATED"
	CodeSMDP                 ErrorCode = "SMDP_ERROR"
	CodeAPDU                 ErrorCode = "APDU_ERROR"
	CodeUnavailable          ErrorCode = "SERVICE_UNAVAILABLE"
	CodeInternal             ErrorCode = "INTERNAL_ERROR"
)

// AppError represents a structured domain error with HTTP and SGP.22/APDU diagnostics.
type AppError struct {
	Kind          error     `json:"-"`
	Code          ErrorCode `json:"code"`
	Message       string    `json:"message"`
	Detail        string    `json:"detail,omitempty"`
	RetryAfterSec int       `json:"retryAfterSec,omitempty"`
	SubjectCode   string    `json:"subjectCode,omitempty"`
	ReasonCode    string    `json:"reasonCode,omitempty"`
	SW1           byte      `json:"sw1,omitempty"`
	SW2           byte      `json:"sw2,omitempty"`
	Cause         error     `json:"-"`
}

func (e *AppError) Error() string {
	if e == nil {
		return ""
	}
	base := e.Message
	if base == "" && e.Kind != nil {
		base = e.Kind.Error()
	}
	if e.Code != "" {
		base = fmt.Sprintf("[%s] %s", e.Code, base)
	}
	if e.SubjectCode != "" || e.ReasonCode != "" {
		base = fmt.Sprintf("%s (subject=%s reason=%s)", base, e.SubjectCode, e.ReasonCode)
	}
	if e.SW1 != 0 || e.SW2 != 0 {
		base = fmt.Sprintf("%s (SW=%02X%02X)", base, e.SW1, e.SW2)
	}
	if e.Cause != nil {
		base = fmt.Sprintf("%s: %v", base, e.Cause)
	}
	return base
}

func (e *AppError) Unwrap() error {
	if e == nil {
		return nil
	}
	if e.Cause != nil {
		return e.Cause
	}
	return e.Kind
}

func (e *AppError) Is(target error) bool {
	if e == nil || target == nil {
		return false
	}
	if target == e.Kind {
		return true
	}
	return errors.Is(e.Cause, target)
}

// NewError creates a structured AppError without an underlying cause.
func NewError(kind error, code ErrorCode, msg string) *AppError {
	if kind == nil {
		kind = ErrInternal
	}
	if code == "" {
		code = CodeInternal
	}
	return &AppError{
		Kind:    kind,
		Code:    code,
		Message: msg,
	}
}

// WrapError creates a structured AppError wrapping an underlying cause.
func WrapError(kind error, code ErrorCode, msg string, cause error) *AppError {
	err := NewError(kind, code, msg)
	err.Cause = cause
	return err
}

// NewSMDPError constructs an AppError for SGP.22 ES9+/ES11 SM-DP+/SM-DS failures.
func NewSMDPError(subjectCode, reasonCode, msg string) *AppError {
	return &AppError{
		Kind:        ErrSMDP,
		Code:        CodeSMDP,
		Message:     msg,
		SubjectCode: subjectCode,
		ReasonCode:  reasonCode,
	}
}

// NewAPDUError constructs an AppError for ISO7816 APDU SW1/SW2 failures.
func NewAPDUError(sw1, sw2 byte, msg string) *AppError {
	return &AppError{
		Kind:    ErrAPDU,
		Code:    CodeAPDU,
		Message: msg,
		SW1:     sw1,
		SW2:     sw2,
	}
}

// NewRateLimitError constructs a rate-limit AppError carrying retry-after seconds.
func NewRateLimitError(retryAfterSec int, msg string) *AppError {
	if retryAfterSec < 1 {
		retryAfterSec = 1
	}
	return &AppError{
		Kind:          ErrRateLimited,
		Code:          CodeRateLimited,
		Message:       msg,
		RetryAfterSec: retryAfterSec,
	}
}

// HTTPStatus maps a domain error or sentinel to an HTTP status code.
func HTTPStatus(err error) int {
	if err == nil {
		return http.StatusOK
	}
	switch {
	case errors.Is(err, ErrInvalidArgument):
		return http.StatusBadRequest
	case errors.Is(err, ErrUnauthorized):
		return http.StatusUnauthorized
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrConflict):
		return http.StatusConflict
	case errors.Is(err, ErrPolicyViolation):
		return http.StatusUnprocessableEntity
	case errors.Is(err, ErrRateLimited):
		return http.StatusTooManyRequests
	case errors.Is(err, ErrUnsupportedHAL):
		return http.StatusNotImplemented
	case errors.Is(err, ErrSMDP), errors.Is(err, ErrAPDU):
		return http.StatusBadGateway
	case errors.Is(err, ErrUnavailable):
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}
