package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"gopkg.in/yaml.v3"

	"github.com/plat5dev/plat5/control-plane/auth"
	"github.com/plat5dev/plat5/control-plane/feed"
	"github.com/plat5dev/plat5/control-plane/store"
	"github.com/plat5dev/plat5/control-plane/telemetry"
	"github.com/plat5dev/plat5/pkg/config"
)

const (
	maxBodyBytes          = 10 << 20 // 10 MiB
	maxChangeReasonLen    = 512
	maxChangeRefLen       = 256
	defaultRevisionsLimit = 50
	maxRevisionsLimit     = 100
	DefaultLongPollWait   = 25 * time.Second
	replicaSeenSecs       = 60
)

// Server wires the public Admin API and internal Feed/Health/Metrics HTTP handlers.
type Server struct {
	Store        *store.Store
	Feed         *feed.Feed
	Counts       config.CountsProvider
	Auth         *auth.Authenticator
	Logger       *slog.Logger
	Tracer       trace.Tracer
	LongPollWait time.Duration
}

func (s *Server) longPollWait() time.Duration {
	if s.LongPollWait > 0 {
		return s.LongPollWait
	}
	return DefaultLongPollWait
}

func (s *Server) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

// PublicHandler returns the Admin API HTTP handler (`PORT`).
func (s *Server) PublicHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /apply", s.wrapAdmin("/apply", s.handleApply))
	mux.Handle("GET /config", s.wrapAdmin("/config", s.handleGetConfig))
	mux.Handle("GET /revisions", s.wrapAdmin("/revisions", s.handleListRevisions))
	mux.Handle("GET /revisions/{rev}", s.wrapAdmin("/revisions/{rev}", s.handleGetRevision))
	mux.Handle("GET /status", s.wrapAdmin("/status", s.handleStatus))
	mux.Handle("GET /auth/whoami", s.wrapAdmin("/auth/whoami", s.handleWhoami))
	mux.Handle("GET /auth/info", s.wrapPublic("/auth/info", s.handleAuthInfo))
	mux.Handle("GET /schema", s.wrapPublic("/schema", s.handleSchema))
	return mux
}

// InternalHandler returns the internal feeds, health, and metrics HTTP handler (`INTERNAL_PORT`).
func (s *Server) InternalHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/live", s.handleHealthLive)
	mux.HandleFunc("GET /health/ready", s.handleHealthReady)
	mux.Handle("GET /metrics", telemetry.MetricsHandler())
	mux.Handle("GET /internal/gateway", s.wrapFeed("/internal/gateway", func(w http.ResponseWriter, r *http.Request, reqID string) {
		s.handleReaderFeed(w, r, reqID, store.ReaderGateway)
	}))
	mux.Handle("GET /internal/identity", s.wrapFeed("/internal/identity", func(w http.ResponseWriter, r *http.Request, reqID string) {
		s.handleReaderFeed(w, r, reqID, store.ReaderIdentity)
	}))
	mux.Handle("GET /internal/services", s.wrapFeed("/internal/services", func(w http.ResponseWriter, r *http.Request, reqID string) {
		s.handleReaderFeed(w, r, reqID, store.ReaderServices)
	}))
	return mux
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func requestIDFromRequest(r *http.Request) string {
	if id := strings.TrimSpace(r.Header.Get("X-Request-Id")); id != "" {
		return id
	}
	return uuid.NewString()
}

func (s *Server) wrapPublic(route string, fn func(http.ResponseWriter, *http.Request, string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := requestIDFromRequest(r)
		w.Header().Set("X-Request-Id", reqID)

		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		var span trace.Span
		if s.Tracer != nil {
			ctx, span = s.Tracer.Start(ctx, r.Method+" "+route, trace.WithSpanKind(trace.SpanKindServer))
			span.SetAttributes(
				attribute.String("http.request.method", r.Method),
				attribute.String("http.route", route),
				attribute.String("url.path", r.URL.Path),
				attribute.String("request_id", reqID),
			)
			if r.URL.RawQuery != "" {
				span.SetAttributes(attribute.String("url.query", telemetry.RedactQuery(r.URL.RawQuery)))
			}
			defer span.End()
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		fn(rec, r.WithContext(ctx), reqID)

		dur := time.Since(start)
		telemetry.RecordRequest(route, r.Method, rec.status, dur.Seconds())
		if span != nil {
			span.SetAttributes(attribute.Int("http.response.status_code", rec.status))
			if rec.status >= 500 {
				span.SetStatus(codes.Error, "")
			}
		}
		if rec.status >= 500 {
			s.logger().Error("request completed",
				"route", route, "method", r.Method, "status", rec.status,
				"duration_ms", float64(dur.Microseconds())/1000.0, "request_id", reqID)
		} else {
			s.logger().Info("request completed",
				"route", route, "method", r.Method, "status", rec.status,
				"duration_ms", float64(dur.Microseconds())/1000.0, "request_id", reqID)
		}
	})
}

func (s *Server) wrapAdmin(route string, fn func(http.ResponseWriter, *http.Request, string, *auth.Actor)) http.Handler {
	return s.wrapPublic(route, func(w http.ResponseWriter, r *http.Request, reqID string) {
		required := config.AccessRead
		if r.Method == http.MethodPost && r.URL.Path == "/apply" {
			dryRun, _ := strconv.ParseBool(r.URL.Query().Get("dry_run"))
			if !dryRun {
				required = config.AccessApply
			}
		}
		actor, failure := s.Auth.Authenticate(r.Context(), r.Header.Get("Authorization"), required)
		if failure != nil {
			telemetry.RecordAuthFailure(failure.Reason)
			s.logger().Warn("control-plane authentication failed",
				"request_id", reqID, "reason", failure.Reason,
				"required", string(required), "method", r.Method, "path", r.URL.Path)
			switch failure.Kind {
			case auth.FailureUnauthorized:
				writeError(w, http.StatusUnauthorized, "invalid_request_error", "UNAUTHORIZED",
					"Authentication required.", reqID, map[string]any{"reason": failure.Reason})
			case auth.FailureForbidden:
				writeError(w, http.StatusForbidden, "invalid_request_error", "FORBIDDEN",
					"Insufficient permissions for this control-plane operation.", reqID,
					map[string]any{"reason": failure.Reason, "required_access": string(failure.Required)})
			case auth.FailureUnavailable:
				writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE",
					"Service temporarily unavailable.", reqID, nil)
			}
			return
		}
		fn(w, r, reqID, actor)
	})
}

func (s *Server) wrapFeed(route string, fn func(http.ResponseWriter, *http.Request, string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := requestIDFromRequest(r)
		w.Header().Set("X-Request-Id", reqID)
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		fn(rec, r, reqID)
		if rec.status >= 500 {
			s.logger().Error("feed request failed", "route", route, "status", rec.status, "request_id", reqID)
		}
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, errType, code, msg, reqID string, details any) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"type":       errType,
			"code":       code,
			"message":    msg,
			"request_id": reqID,
			"details":    details,
		},
	})
}

func writeValidationErrors(w http.ResponseWriter, reqID string, fields []config.FieldError) {
	msg := "That doesn't look right."
	if len(fields) == 1 {
		msg = fields[0].Error()
	} else if len(fields) > 1 {
		msg = fmt.Sprintf("%s (and %d more)", fields[0].Error(), len(fields)-1)
	}
	writeError(w, http.StatusUnprocessableEntity, "invalid_request_error", "VALIDATION_ERROR",
		msg, reqID, map[string]any{"fields": fields})
}

func writeRefused(w http.ResponseWriter, reqID string, r *config.RefusedError, logger *slog.Logger) {
	switch r.Kind {
	case config.RefusedInvalid:
		writeValidationErrors(w, reqID, r.Fields)
	case config.RefusedStale:
		writeError(w, http.StatusConflict, "invalid_request_error", "PLAN_STALE",
			"The deployment changed since this plan was made. Plan again.", reqID,
			map[string]any{
				"precondition": r.Precondition,
				"expected":     r.Expected,
				"actual":       r.Actual,
			})
	case config.RefusedCountsUnavailable:
		logger.Error("plan counts unavailable", "error", r.Message, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE",
			"Service temporarily unavailable.", reqID, nil)
	}
}

func (s *Server) handleHealthLive(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "healthy"})
}

func (s *Server) handleHealthReady(w http.ResponseWriter, r *http.Request) {
	pingCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	pgOK := s.Store.Ping(pingCtx) == nil
	jwksOK := s.Auth.IsReady()
	if pgOK && jwksOK {
		writeJSON(w, http.StatusOK, map[string]any{"status": "healthy"})
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{
		"status": "unhealthy",
		"checks": map[string]any{
			"postgres_ready": pgOK,
			"jwks_ready":     jwksOK,
		},
	})
}

func (s *Server) handleAuthInfo(w http.ResponseWriter, _ *http.Request, _ string) {
	writeJSON(w, http.StatusOK, s.Auth.AuthInfo())
}

func (s *Server) handleWhoami(w http.ResponseWriter, _ *http.Request, _ string, actor *auth.Actor) {
	writeJSON(w, http.StatusOK, map[string]any{
		"actor":  actor,
		"access": string(actor.Access),
	})
}

func (s *Server) handleSchema(w http.ResponseWriter, _ *http.Request, reqID string) {
	bundle, err := config.SchemaBundle()
	if err != nil {
		s.logger().Error("schema bundle error", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func parseOptionalHeader(r *http.Request, name string, maxLen int) (string, string) {
	raw := r.Header.Get(name)
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}
	if len(trimmed) > maxLen {
		return "", fmt.Sprintf("%s must be at most %d bytes.", name, maxLen)
	}
	for _, ch := range trimmed {
		if unicode.IsControl(ch) {
			return "", fmt.Sprintf("%s must not contain control characters.", name)
		}
	}
	return trimmed, ""
}

func parseRequestBody(r *http.Request) (map[string]any, string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, fmt.Sprintf("Malformed request: %v", err)
	}
	if len(body) > maxBodyBytes {
		return nil, "Request body too large."
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, "The body is empty."
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	var parsed any
	if strings.Contains(ct, "yaml") || strings.Contains(ct, "yml") {
		if err := yaml.Unmarshal(body, &parsed); err != nil {
			return nil, fmt.Sprintf("Malformed request: %v", err)
		}
	} else {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err != nil {
			return nil, fmt.Sprintf("Malformed request: %v", err)
		}
	}
	norm, _, err := config.NormalizeJSON(parsed)
	if err != nil {
		return nil, fmt.Sprintf("Malformed request: %v", err)
	}
	m, ok := norm.(map[string]any)
	if !ok {
		return nil, "" // handled as 422 "the config must be an object"
	}
	return m, ""
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request, reqID string, actor *auth.Actor) {
	dryRun := false
	if rawDR := r.URL.Query().Get("dry_run"); rawDR != "" {
		b, err := strconv.ParseBool(rawDR)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST",
				"dry_run must be a boolean.", reqID, nil)
			return
		}
		dryRun = b
	}

	reason, errMsg := parseOptionalHeader(r, "X-Plat5-Change-Reason", maxChangeReasonLen)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST", errMsg, reqID, nil)
		return
	}
	changeRef, errMsg := parseOptionalHeader(r, "X-Plat5-Change-Ref", maxChangeRefLen)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST", errMsg, reqID, nil)
		return
	}
	meta := &store.ChangeMetadata{Reason: reason, Ref: changeRef}
	if meta.IsEmpty() {
		meta = nil
	}

	bodyMap, badReq := parseRequestBody(r)
	if badReq != "" {
		writeError(w, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST", badReq, reqID, nil)
		return
	}
	if bodyMap == nil {
		writeValidationErrors(w, reqID, []config.FieldError{{Message: "the config must be an object"}})
		return
	}

	var expect *config.Expect
	if rawExp, hasExp := bodyMap["expect"]; hasExp {
		delete(bodyMap, "expect")
		expBytes, err := json.Marshal(rawExp)
		if err != nil {
			writeValidationErrors(w, reqID, []config.FieldError{{Path: "expect", Message: err.Error()}})
			return
		}
		var exp config.Expect
		dec := json.NewDecoder(bytes.NewReader(expBytes))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&exp); err != nil {
			writeValidationErrors(w, reqID, []config.FieldError{{Path: "expect", Message: err.Error()}})
			return
		}
		expect = &exp
	}

	checked, fieldErrs, err := config.ParseAndCheck(bodyMap)
	if err != nil {
		s.logger().Error("schema check error", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}
	if len(fieldErrs) > 0 {
		writeValidationErrors(w, reqID, fieldErrs)
		return
	}

	nextServed, err := config.ServedOf(checked)
	if err != nil {
		s.logger().Error("served build error", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}

	if dryRun {
		rev, current, err := s.Store.Served(r.Context())
		if err != nil {
			s.logger().Error("postgres read failed", "error", err, "request_id", reqID)
			writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
			return
		}
		plan, refused := config.MakePlan(r.Context(), rev, current, nextServed, s.Counts, reqID)
		if refused != nil {
			writeRefused(w, reqID, refused, s.logger())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"revision": plan.Revision,
			"summary":  plan.Summary,
			"changes":  plan.Changes,
			"services": nextServed.Gateway["services"],
		})
		return
	}

	if expect == nil {
		writeValidationErrors(w, reqID, []config.FieldError{config.MissingExpectError()})
		return
	}

	rev, current, err := s.Store.Served(r.Context())
	if err != nil {
		s.logger().Error("postgres read failed", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}
	plan, refused := config.ApplyPlan(r.Context(), rev, current, nextServed, expect, s.Counts, reqID)
	if refused != nil {
		writeRefused(w, reqID, refused, s.logger())
		return
	}
	if plan.IsEmpty() {
		writeJSON(w, http.StatusOK, map[string]any{
			"revision": rev,
			"summary":  plan.Summary,
		})
		return
	}

	locked, err := s.Store.Lock(r.Context())
	if err != nil {
		s.logger().Error("postgres lock failed", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}
	if locked.Revision != expect.Revision {
		locked.Rollback(r.Context())
		writeRefused(w, reqID, &config.RefusedError{
			Kind:         config.RefusedStale,
			Precondition: "revision",
			Expected:     expect.Revision,
			Actual:       locked.Revision,
		}, s.logger())
		return
	}

	revActor := &store.RevisionActor{
		Type:       actor.Type,
		Issuer:     actor.Issuer,
		IssuerName: actor.IssuerName,
		Subject:    actor.Subject,
	}
	newRev, err := s.Store.Write(r.Context(), locked, bodyMap, nextServed, plan.Summary, reqID, revActor, meta)
	if err != nil {
		s.logger().Error("postgres write failed", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}
	s.Feed.Advance(newRev)
	writeJSON(w, http.StatusOK, map[string]any{
		"revision": newRev,
		"summary":  plan.Summary,
	})
}

func formatRevision(r *store.Revision, includeConfig bool) map[string]any {
	out := map[string]any{
		"revision":   r.Revision,
		"created_at": r.CreatedAt.UTC().Format(time.RFC3339Nano),
		"request_id": r.RequestID,
		"summary":    r.Summary,
		"actor":      r.Actor,
	}
	if r.Metadata != nil {
		out["metadata"] = r.Metadata
	}
	if includeConfig {
		out["config"] = r.Config
	}
	return out
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request, reqID string, _ *auth.Actor) {
	cur, err := s.Store.Current(r.Context())
	if err != nil {
		s.logger().Error("postgres read failed", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}
	if cur == nil {
		writeError(w, http.StatusNotFound, "invalid_request_error", "NOT_FOUND", "Resource not found.", reqID,
			map[string]any{"resource": "config", "id": "head"})
		return
	}
	writeJSON(w, http.StatusOK, formatRevision(cur, true))
}

func (s *Server) handleListRevisions(w http.ResponseWriter, r *http.Request, reqID string, _ *auth.Actor) {
	q := r.URL.Query()
	for k := range q {
		if k != "limit" && k != "starting_after" {
			writeValidationErrors(w, reqID, []config.FieldError{{Path: "query", Message: fmt.Sprintf("unknown query parameter %q", k)}})
			return
		}
	}
	limit := int64(defaultRevisionsLimit)
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 1 {
			writeValidationErrors(w, reqID, []config.FieldError{{Path: "limit", Message: "must be a positive integer"}})
			return
		}
		if n > maxRevisionsLimit {
			n = maxRevisionsLimit
		}
		limit = n
	}
	var startingAfter *int64
	if raw := q.Get("starting_after"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 1 {
			writeValidationErrors(w, reqID, []config.FieldError{{Path: "starting_after", Message: "must be a positive revision number"}})
			return
		}
		startingAfter = &n
	}

	revs, hasMore, err := s.Store.Revisions(r.Context(), limit, startingAfter)
	if err != nil {
		s.logger().Error("postgres read failed", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}
	items := make([]map[string]any, len(revs))
	for i := range revs {
		items[i] = formatRevision(&revs[i], false)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"revisions": items,
		"has_more":  hasMore,
	})
}

func (s *Server) handleGetRevision(w http.ResponseWriter, r *http.Request, reqID string, _ *auth.Actor) {
	revStr := r.PathValue("rev")
	rev, err := strconv.ParseInt(revStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST", "revision must be an integer.", reqID, nil)
		return
	}
	found, err := s.Store.RevisionByID(r.Context(), rev)
	if err != nil {
		s.logger().Error("postgres read failed", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}
	if found == nil {
		writeError(w, http.StatusNotFound, "invalid_request_error", "NOT_FOUND", "Resource not found.", reqID,
			map[string]any{"resource": "revision", "id": revStr})
		return
	}
	writeJSON(w, http.StatusOK, formatRevision(found, true))
}

func formatReplicas(list []store.Replica) []map[string]any {
	out := make([]map[string]any, len(list))
	for i, r := range list {
		var refused any
		if r.Report.Refused != nil {
			reason := ""
			if r.Report.Reason != nil {
				reason = *r.Report.Reason
			}
			refused = map[string]any{
				"revision": *r.Report.Refused,
				"reason":   reason,
			}
		}
		out[i] = map[string]any{
			"replica": r.Report.Replica,
			"loaded":  r.Report.Loaded,
			"refused": refused,
			"seen_at": r.SeenAt.UTC().Format(time.RFC3339Nano),
		}
	}
	return out
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, reqID string, _ *auth.Actor) {
	head, err := s.Store.Head(r.Context())
	if err != nil {
		s.logger().Error("postgres read failed", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}
	gw, err := s.Store.Replicas(r.Context(), store.ReaderGateway, replicaSeenSecs)
	if err != nil {
		s.logger().Error("postgres read failed", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}
	id, err := s.Store.Replicas(r.Context(), store.ReaderIdentity, replicaSeenSecs)
	if err != nil {
		s.logger().Error("postgres read failed", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"revision": head,
		"gateway":  formatReplicas(gw),
		"identity": formatReplicas(id),
	})
}

func (s *Server) handleReaderFeed(w http.ResponseWriter, r *http.Request, reqID string, reader store.Reader) {
	q := r.URL.Query()
	var after *int64
	if raw := q.Get("after"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST", "after must be an integer.", reqID, nil)
			return
		}
		after = &n
	}

	if replica := q.Get("replica"); replica != "" && (reader == store.ReaderGateway || reader == store.ReaderIdentity) {
		var loaded int64
		if raw := q.Get("loaded"); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST", "loaded must be an integer.", reqID, nil)
				return
			}
			loaded = n
		}
		var refused *int64
		var reason *string
		if raw := q.Get("refused"); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST", "refused must be an integer.", reqID, nil)
				return
			}
			refused = &n
			if rsn := q.Get("reason"); rsn != "" {
				reason = &rsn
			}
		}
		if err := s.Store.ReportReplica(r.Context(), reader, store.Report{
			Replica: replica,
			Loaded:  loaded,
			Refused: refused,
			Reason:  reason,
		}); err != nil {
			s.logger().Warn("reader report not kept", "error", err, "replica", replica, "reader", string(reader))
		}
	}

	if after != nil {
		if !s.Feed.WaitPast(r.Context(), *after, s.longPollWait()) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}

	rev, body, err := s.Store.CurrentBody(r.Context(), reader)
	if err != nil {
		s.logger().Error("postgres feed read failed", "error", err, "request_id", reqID)
		writeError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable.", reqID, nil)
		return
	}
	if body == nil {
		writeError(w, http.StatusNotFound, "invalid_request_error", "NOT_FOUND", "Resource not found.", reqID,
			map[string]any{"resource": "config", "id": "head"})
		return
	}
	writeJSON(w, http.StatusOK, config.FeedBody(rev, body))
}
