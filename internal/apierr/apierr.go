// Package apierr writes the Plat5 error envelope.
package apierr

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

type ctxKey struct{}

// WithRequestID stores the request id that every error carries.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// RequestID returns the id stored by WithRequestID, or "".
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(ctxKey{}).(string)
	return id
}

type envelope struct {
	Error body `json:"error"`
}

type body struct {
	Type      string  `json:"type"`
	Code      string  `json:"code"`
	Message   string  `json:"message"`
	RequestID *string `json:"request_id"`
	Details   any     `json:"details"`
}

func write(w http.ResponseWriter, r *http.Request, status int, typ, code, message string, details any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	var reqID *string
	if id := RequestID(r.Context()); id != "" {
		reqID = &id
	}
	_ = json.NewEncoder(w).Encode(envelope{Error: body{
		Type:      typ,
		Code:      code,
		Message:   message,
		RequestID: reqID,
		Details:   details,
	}})
}

// Unauthorized is a missing or invalid operator token. reason is missing, invalid, or expired.
func Unauthorized(w http.ResponseWriter, r *http.Request, reason string) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	write(w, r, http.StatusUnauthorized, "invalid_request_error", "UNAUTHORIZED", "Authentication required.", map[string]string{"reason": reason})
}

func InvalidRequest(w http.ResponseWriter, r *http.Request) {
	write(w, r, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST", "Malformed request.", nil)
}

// InvalidRequestMessage is 400 INVALID_REQUEST with a specific actionable reason.
func InvalidRequestMessage(w http.ResponseWriter, r *http.Request, message string, details any) {
	if message == "" {
		message = "Malformed request."
	}
	write(w, r, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST", message, details)
}

// Forbidden is an AuthZEN policy denial. reason is optional PDP context.reason.
func Forbidden(w http.ResponseWriter, r *http.Request, reason string) {
	var details any
	if reason != "" {
		details = map[string]string{"reason": reason}
	}
	write(w, r, http.StatusForbidden, "invalid_request_error", "FORBIDDEN", "Permission denied.", details)
}

// PayloadTooLarge is 413 PAYLOAD_TOO_LARGE naming the configured byte limit when known.
func PayloadTooLarge(w http.ResponseWriter, r *http.Request, maxSizeBytes int64) {
	var details any
	if maxSizeBytes > 0 {
		details = map[string]int64{"max_size_bytes": maxSizeBytes}
	}
	write(w, r, http.StatusRequestEntityTooLarge, "invalid_request_error", "PAYLOAD_TOO_LARGE", "Request body exceeds maximum allowed size.", details)
}

func NotFound(w http.ResponseWriter, r *http.Request) {
	write(w, r, http.StatusNotFound, "invalid_request_error", "NOT_FOUND", "Resource not found.", nil)
}

func CursorAhead(w http.ResponseWriter, r *http.Request) {
	CursorAheadDetails(w, r, "Cursor is ahead of the audit export log.", map[string]any{"reason": "ahead"})
}

// CursorAheadDetails is 409 CURSOR_AHEAD with structured reason metadata (ahead, timeline_mismatch, pruned).
func CursorAheadDetails(w http.ResponseWriter, r *http.Request, message string, details any) {
	if message == "" {
		message = "Cursor is not valid for the current audit export log."
	}
	write(w, r, http.StatusConflict, "invalid_request_error", "CURSOR_AHEAD", message, details)
}

// NotFoundResource is a 404 naming what wasn't found, such as a route's node.
func NotFoundResource(w http.ResponseWriter, r *http.Request, resource, id string) {
	write(w, r, http.StatusNotFound, "invalid_request_error", "NOT_FOUND", "Resource not found.",
		map[string]string{"resource": resource, "id": id})
}

func Internal(w http.ResponseWriter, r *http.Request) {
	write(w, r, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred.", nil)
}

func Unavailable(w http.ResponseWriter, r *http.Request) {
	write(w, r, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", nil)
}

// BadGateway is an upstream that couldn't be reached, timed out, or failed mid-response:
// 502 with the SERVICE_UNAVAILABLE code, as Plat5's gateway answers it.
func BadGateway(w http.ResponseWriter, r *http.Request) {
	write(w, r, http.StatusBadGateway, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", nil)
}

// Field is one invalid input, in details.fields.
type Field struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

const defaultValidationSummary = "Request validation failed."

// Validation is 422 VALIDATION_ERROR naming the fields at fault.
func Validation(w http.ResponseWriter, r *http.Request, paths ...string) {
	fields := make([]Field, len(paths))
	for i, p := range paths {
		fields[i] = Field{Path: p, Message: fmt.Sprintf("Invalid value for %q.", p)}
	}
	ValidationFields(w, r, "", fields...)
}

// ValidationFields is 422 VALIDATION_ERROR with explicit per-field messages.
func ValidationFields(w http.ResponseWriter, r *http.Request, summary string, fields ...Field) {
	if summary == "" {
		if len(fields) == 1 && fields[0].Message != "" {
			summary = fields[0].Message
		} else {
			summary = defaultValidationSummary
		}
	}
	var details any
	if len(fields) > 0 {
		details = map[string]any{"fields": fields}
	}
	write(w, r, http.StatusUnprocessableEntity, "invalid_request_error", "VALIDATION_ERROR", summary, details)
}

// ValidationMessage is 422 VALIDATION_ERROR with a specific message (e.g. config reload errors).
func ValidationMessage(w http.ResponseWriter, r *http.Request, message string) {
	write(w, r, http.StatusUnprocessableEntity, "invalid_request_error", "VALIDATION_ERROR", message, nil)
}
