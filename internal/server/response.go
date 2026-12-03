package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"esim-manager/internal/domain"
)

const maxJSONBodyBytes = 1 << 20 // 1 MiB

var errMethodNotAllowed = errors.New("method not allowed")

func methodNotAllowedError(method string) error {
	return &domain.AppError{
		Kind:    errMethodNotAllowed,
		Code:    "METHOD_NOT_ALLOWED",
		Message: fmt.Sprintf("HTTP method %s is not allowed for this endpoint", method),
	}
}

// ErrorBody is the structured error payload serialized inside ErrorEnvelope.
type ErrorBody struct {
	Code          domain.ErrorCode `json:"code"`
	Message       string           `json:"message"`
	Detail        string           `json:"detail,omitempty"`
	RetryAfterSec int              `json:"retryAfterSec,omitempty"`
	SubjectCode   string           `json:"subjectCode,omitempty"`
	ReasonCode    string           `json:"reasonCode,omitempty"`
	SW1           byte             `json:"sw1,omitempty"`
	SW2           byte             `json:"sw2,omitempty"`
}

// ErrorEnvelope is the canonical structured error response across all /api/v1 endpoints.
type ErrorEnvelope struct {
	Error ErrorBody `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"INTERNAL_ERROR","message":"failed to serialize response"}}`))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeError(w http.ResponseWriter, err error) {
	if err == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	status := domain.HTTPStatus(err)
	if errors.Is(err, errMethodNotAllowed) {
		status = http.StatusMethodNotAllowed
	}

	body := ErrorBody{
		Code:    defaultCodeForStatus(status),
		Message: err.Error(),
	}

	var appErr *domain.AppError
	if errors.As(err, &appErr) && appErr != nil {
		if appErr.Code != "" {
			body.Code = appErr.Code
		}
		if appErr.Message != "" {
			body.Message = appErr.Message
		}
		body.Detail = appErr.Detail
		body.RetryAfterSec = appErr.RetryAfterSec
		body.SubjectCode = appErr.SubjectCode
		body.ReasonCode = appErr.ReasonCode
		body.SW1 = appErr.SW1
		body.SW2 = appErr.SW2
		if body.Detail == "" && appErr.Cause != nil {
			body.Detail = appErr.Cause.Error()
		}
	}

	if body.RetryAfterSec > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(body.RetryAfterSec))
	} else if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}

	writeJSON(w, status, ErrorEnvelope{Error: body})
}

func defaultCodeForStatus(status int) domain.ErrorCode {
	switch status {
	case http.StatusBadRequest:
		return domain.CodeInvalidArgument
	case http.StatusUnauthorized:
		return domain.CodeUnauthorized
	case http.StatusForbidden:
		return domain.CodeForbidden
	case http.StatusNotFound:
		return domain.CodeNotFound
	case http.StatusConflict:
		return domain.CodeConflict
	case http.StatusUnprocessableEntity:
		return domain.CodePolicyViolation
	case http.StatusTooManyRequests:
		return domain.CodeRateLimited
	case http.StatusNotImplemented:
		return domain.CodeUnsupportedHAL
	case http.StatusBadGateway:
		return domain.CodeSMDP
	case http.StatusServiceUnavailable:
		return domain.CodeUnavailable
	default:
		return domain.CodeInternal
	}
}

// decodeJSONObject strictly decodes a JSON object `{ ... }` into dst,
// rejecting arrays, primitives, null, oversized payloads, and trailing tokens with 400.
func decodeJSONObject(r *http.Request, dst any, allowEmpty bool) error {
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "request body is required")
	}
	defer r.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBodyBytes+1))
	if err != nil {
		return domain.WrapError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "failed to read request body", err)
	}
	if len(raw) > maxJSONBodyBytes {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "request body exceeds maximum size")
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if allowEmpty {
			return nil
		}
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "request body cannot be empty")
	}
	if trimmed[0] != '{' {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "expected JSON object body")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(dst); err != nil {
		return domain.WrapError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, fmt.Sprintf("invalid JSON body: %v", err), err)
	}

	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "unexpected trailing data after JSON object")
	}
	return nil
}

func parseQueryInt(r *http.Request, key string, def, minVal, maxVal int) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return def, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("query parameter %q must be an integer", key))
	}
	if v < minVal {
		return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("query parameter %q must be >= %d", key, minVal))
	}
	if maxVal > 0 && v > maxVal {
		v = maxVal
	}
	return v, nil
}

func parseQueryOptionalInt(r *http.Request, key string) (*int, error) {
	if !r.URL.Query().Has(key) {
		return nil, nil
	}
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return nil, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("query parameter %q must be an integer", key))
	}
	return &v, nil
}

func parseQueryOptionalInt64(r *http.Request, key string) (*int64, error) {
	if !r.URL.Query().Has(key) {
		return nil, nil
	}
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return nil, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("query parameter %q must be an integer", key))
	}
	return &v, nil
}

func parseQueryOptionalBool(r *http.Request, key string) (*bool, error) {
	if !r.URL.Query().Has(key) {
		return nil, nil
	}
	raw := strings.TrimSpace(strings.ToLower(r.URL.Query().Get(key)))
	if raw == "" {
		return nil, nil
	}
	switch raw {
	case "1", "true", "yes":
		b := true
		return &b, nil
	case "0", "false", "no":
		b := false
		return &b, nil
	default:
		return nil, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("query parameter %q must be a boolean", key))
	}
}

func parsePathInt64(r *http.Request, name string) (int64, error) {
	raw := strings.TrimSpace(r.PathValue(name))
	if raw == "" {
		return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("missing path parameter %q", name))
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid integer path parameter %q: %q", name, raw))
	}
	return v, nil
}

func parsePathUint64(r *http.Request, name string) (uint64, error) {
	raw := strings.TrimSpace(r.PathValue(name))
	if raw == "" {
		return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("missing path parameter %q", name))
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument,
			fmt.Sprintf("invalid unsigned integer path parameter %q: %q", name, raw))
	}
	return v, nil
}
