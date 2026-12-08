package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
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
	"github.com/plat5dev/plat5/internal/svc/apierr"
	"github.com/plat5dev/plat5/pkg/config"
	cfgauth "github.com/plat5dev/plat5/pkg/config/auth"
	"github.com/plat5dev/plat5/pkg/config/plan"
)

const (
	maxBodyBytes          = 10 << 20 // 10 MiB
	maxRequestIDLen       = 128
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
	Counts       plan.CountsProvider
	Auth         *auth.Authenticator
	Logger       *slog.Logger
	Tracer       trace.Tracer
	LongPollWait time.Duration
	Draining     *atomic.Bool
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

func (s *Server) isDraining() bool {
	return s.Draining != nil && s.Draining.Load()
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
	return s.withBaseMiddleware(mux, true)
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
	return s.withBaseMiddleware(mux, false)
}

func (s *Server) withBaseMiddleware(mux *http.ServeMux, cacheNoStore bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := sanitizeRequestID(r.Header.Get("X-Request-Id"))
		if reqID == "" {
			reqID = sanitizeRequestID(r.Header.Get("X-Request-ID"))
		}
		if reqID == "" {
			reqID = uuid.NewString()
		}
		w.Header().Set("X-Request-Id", reqID)
		setSecurityHeaders(w, r, cacheNoStore)

		defer func() {
			if rec := recover(); rec != nil {
				s.logger().ErrorContext(r.Context(), "panic recovered in control-plane handler",
					"panic", fmt.Sprint(rec),
					"stack", string(debug.Stack()),
					"request_id", reqID,
					"method", r.Method,
					"path", r.URL.Path,
				)
				apierr.WriteHTTP(w, reqID, apierr.Internal())
			}
		}()

		h, pattern := mux.Handler(r)
		if pattern == "" {
			// Intercept ServeMux's plain-text 404/405 and emit Plat5 JSON error envelopes
			// while preserving the Allow header on 405 Method Not Allowed.
			cw := &muxErrorCatcher{header: w.Header()}
			h.ServeHTTP(cw, r)
			if cw.status == http.StatusMethodNotAllowed {
				apierr.WriteHTTP(w, reqID, apierr.MethodNotAllowed())
				return
			}
			apierr.WriteHTTP(w, reqID, apierr.NotFound("route", r.URL.Path))
			return
		}
		h.ServeHTTP(w, r)
	})
}

type muxErrorCatcher struct {
	header http.Header
	status int
}

func (c *muxErrorCatcher) Header() http.Header         { return c.header }
func (c *muxErrorCatcher) Write(b []byte) (int, error) { return len(b), nil }
func (c *muxErrorCatcher) WriteHeader(code int)        { c.status = code }

func setSecurityHeaders(w http.ResponseWriter, r *http.Request, cacheNoStore bool) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if cacheNoStore {
		h.Set("Cache-Control", "no-store")
	}
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

func sanitizeRequestID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxRequestIDLen {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return ""
		}
	}
	return s
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func requestIDFromResp(w http.ResponseWriter) string {
	if id := w.Header().Get("X-Request-Id"); id != "" {
		return id
	}
	id := uuid.NewString()
	w.Header().Set("X-Request-Id", id)
	return id
}

func (s *Server) wrapPublic(route string, fn func(http.ResponseWriter, *http.Request, string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := requestIDFromResp(w)

		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		var span trace.Span
		if s.Tracer != nil {
			ctx, span = s.Tracer.Start(ctx, r.Method+" "+route, trace.WithSpanKind(trace.SpanKindServer))
			defer span.End()
			span.SetAttributes(
				attribute.String("http.request.method", r.Method),
				attribute.String("http.route", route),
				attribute.String("url.path", r.URL.Path),
				attribute.String("plat5.request_id", reqID),
			)
			if q := telemetry.RedactQuery(r.URL.RawQuery); q != "" {
				span.SetAttributes(attribute.String("url.query", q))
			}
			r = r.WithContext(ctx)
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		fn(rec, r, reqID)

		dur := time.Since(start)
		telemetry.RecordRequest(route, r.Method, rec.status, dur.Seconds())
		if span != nil {
			span.SetAttributes(attribute.Int("http.response.status_code", rec.status))
			if rec.status >= 500 {
				span.SetStatus(codes.Error, http.StatusText(rec.status))
			}
		}
		if rec.status >= 500 {
			s.logger().ErrorContext(r.Context(), "control-plane request",
				"method", r.Method, "route", route, "status", rec.status,
				"duration_ms", float64(dur.Microseconds())/1000.0, "request_id", reqID)
		} else {
			s.logger().InfoContext(r.Context(), "control-plane request",
				"method", r.Method, "route", route, "status", rec.status,
				"duration_ms", float64(dur.Microseconds())/1000.0, "request_id", reqID)
		}
	})
}

func (s *Server) wrapAdmin(route string, fn func(http.ResponseWriter, *http.Request, string, *auth.Actor)) http.Handler {
	return s.wrapPublic(route, func(w http.ResponseWriter, r *http.Request, reqID string) {
		required := cfgauth.AccessRead
		if r.Method == http.MethodPost && r.URL.Path == "/apply" {
			dryRun, _ := strconv.ParseBool(r.URL.Query().Get("dry_run"))
			if !dryRun {
				required = cfgauth.AccessApply
			}
		}
		actor, failure := s.Auth.Authenticate(r.Context(), r.Header.Get("Authorization"), required)
		if failure != nil {
			telemetry.RecordAuthFailure(failure.Reason)
			s.logger().WarnContext(r.Context(), "control-plane authentication failed",
				"request_id", reqID, "reason", failure.Reason,
				"required", string(required), "method", r.Method, "path", r.URL.Path)
			switch failure.Kind {
			case auth.FailureUnauthorized:
				apierr.WriteHTTP(w, reqID, apierr.Unauthorized(failure.Reason))
			case auth.FailureForbidden:
				apierr.WriteHTTP(w, reqID, &apierr.APIError{
					Type:    "invalid_request_error",
					Code:    "FORBIDDEN",
					Message: "Insufficient permissions for this control-plane operation.",
					Details: map[string]any{"reason": failure.Reason, "required_access": string(failure.Required)},
					Status:  http.StatusForbidden,
					Kind:    apierr.KindAuth,
				})
			case auth.FailureUnavailable:
				apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
			}
			return
		}
		fn(w, r, reqID, actor)
	})
}

func (s *Server) wrapFeed(route string, fn func(http.ResponseWriter, *http.Request, string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := requestIDFromResp(w)
		w.Header().Set("Cache-Control", "no-store")
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		fn(rec, r, reqID)
		telemetry.RecordRequest(route, r.Method, rec.status, time.Since(start).Seconds())
		if rec.status >= 500 {
			s.logger().ErrorContext(r.Context(), "feed request failed", "route", route, "status", rec.status, "request_id", reqID)
		}
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeValidationErrors(w http.ResponseWriter, reqID string, fields []config.FieldError) {
	msg := apierr.FallbackValidation
	if len(fields) == 1 {
		msg = fields[0].Error()
	} else if len(fields) > 1 {
		msg = fmt.Sprintf("%s (and %d more)", fields[0].Error(), len(fields)-1)
	}
	errFields := make([]apierr.Field, len(fields))
	for i, f := range fields {
		errFields[i] = apierr.Field{Path: f.Path, Message: f.Message}
	}
	apierr.WriteHTTP(w, reqID, apierr.ValidationFields(msg, errFields...))
}

func writeRefused(w http.ResponseWriter, reqID string, err error, logger *slog.Logger) {
	var r *plan.RefusedError
	if !errors.As(err, &r) {
		logger.Error("unexpected plan error", "error", err, "request_id", reqID)
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
		return
	}
	switch r.Kind {
	case plan.RefusedInvalid:
		writeValidationErrors(w, reqID, r.Fields)
	case plan.RefusedStale:
		apierr.WriteHTTP(w, reqID, apierr.State(
			"PLAN_STALE",
			"The deployment changed since this plan was made. Plan again.",
			map[string]any{
				"precondition": r.Precondition,
				"expected":     r.Expected,
				"actual":       r.Actual,
			},
		))
	case plan.RefusedCountsUnavailable:
		logger.Error("plan counts unavailable", "error", r.Message, "request_id", reqID)
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
	}
}

func (s *Server) handleHealthLive(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "healthy"})
}

// handleHealthReady gates readiness on Postgres + !draining, and additionally
// on jwks_ready whenever OIDC is configured without a static ADMIN_TOKEN
// fallback so an OIDC-only control plane without fresh JWKS does not report 200.
func (s *Server) handleHealthReady(w http.ResponseWriter, r *http.Request) {
	draining := s.isDraining()
	pingCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	pgOK := !draining && s.Store != nil && s.Store.Ping(pingCtx) == nil
	jwksOK := s.Auth == nil || s.Auth.IsReady()
	jwksRequired := s.Auth != nil && s.Auth.RequiresJWKSForReadiness()
	ready := pgOK && (!jwksRequired || jwksOK)
	checks := map[string]any{
		"postgres_ready": pgOK,
		"jwks_ready":     jwksOK,
		"draining":       draining,
	}
	if ready {
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "healthy",
			"checks": checks,
		})
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{
		"status": "unhealthy",
		"checks": checks,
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
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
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

func hasYAMLAnchorsOrAliases(root *yaml.Node) bool {
	if root == nil {
		return false
	}
	stack := []*yaml.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n == nil {
			continue
		}
		if n.Kind == yaml.AliasNode || n.Anchor != "" {
			return true
		}
		stack = append(stack, n.Content...)
	}
	return false
}

func (s *Server) parseRequestBody(r *http.Request, reqID string) (map[string]any, *apierr.APIError) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		s.logger().WarnContext(r.Context(), "failed reading request body", "error", err, "request_id", reqID)
		return nil, apierr.InvalidRequest("Request body could not be read.")
	}
	if len(body) > maxBodyBytes {
		return nil, apierr.PayloadTooLarge(maxBodyBytes)
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, apierr.InvalidRequest("Request body must not be empty.")
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	var parsed any
	if strings.Contains(ct, "yaml") || strings.Contains(ct, "yml") {
		var doc yaml.Node
		dec := yaml.NewDecoder(bytes.NewReader(body))
		if err := dec.Decode(&doc); err != nil {
			s.logger().DebugContext(r.Context(), "invalid yaml request body", "error", err, "request_id", reqID)
			return nil, apierr.InvalidRequest("Request body is not valid YAML.")
		}
		if hasYAMLAnchorsOrAliases(&doc) {
			return nil, apierr.InvalidRequest("YAML anchors and aliases are not supported.")
		}
		var extra yaml.Node
		if err := dec.Decode(&extra); err != nil {
			if !errors.Is(err, io.EOF) {
				return nil, apierr.InvalidRequest("Request body is not valid YAML.")
			}
		} else {
			return nil, apierr.InvalidRequest("Multi-document YAML is not supported.")
		}
		if err := doc.Decode(&parsed); err != nil {
			s.logger().DebugContext(r.Context(), "invalid yaml request body", "error", err, "request_id", reqID)
			return nil, apierr.InvalidRequest("Request body is not valid YAML.")
		}
	} else {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err != nil {
			s.logger().DebugContext(r.Context(), "invalid json request body", "error", err, "request_id", reqID)
			return nil, apierr.InvalidRequest("Request body is not valid JSON.")
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, apierr.InvalidRequest("Request body contains unexpected trailing data.")
		}
	}
	norm, _, err := config.NormalizeJSON(parsed)
	if err != nil {
		s.logger().DebugContext(r.Context(), "normalize request body failed", "error", err, "request_id", reqID)
		return nil, apierr.InvalidRequest("Request body could not be parsed.")
	}
	m, ok := norm.(map[string]any)
	if !ok {
		return nil, nil // caller emits 422 "the config must be an object"
	}
	return m, nil
}

func parseExpectField(rawExp any) (*plan.Expect, *config.FieldError) {
	m, ok := rawExp.(map[string]any)
	if !ok || m == nil {
		return nil, &config.FieldError{
			Path:    "expect",
			Message: "must be an object with a non-negative revision integer",
		}
	}
	for k := range m {
		if k != "revision" {
			return nil, &config.FieldError{
				Path:    "expect." + k,
				Message: fmt.Sprintf("unknown field %q", k),
			}
		}
	}
	rawRev, hasRev := m["revision"]
	if !hasRev || rawRev == nil {
		return nil, &config.FieldError{
			Path:    "expect.revision",
			Message: "required: the revision the plan was made against (0 for the first apply)",
		}
	}
	num, ok := rawRev.(json.Number)
	if !ok {
		return nil, &config.FieldError{
			Path:    "expect.revision",
			Message: "must be a non-negative integer",
		}
	}
	rev, err := num.Int64()
	if err != nil || rev < 0 {
		return nil, &config.FieldError{
			Path:    "expect.revision",
			Message: "must be a non-negative integer",
		}
	}
	return &plan.Expect{Revision: rev}, nil
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request, reqID string, actor *auth.Actor) {
	dryRun := false
	if rawDR := r.URL.Query().Get("dry_run"); rawDR != "" {
		b, err := strconv.ParseBool(rawDR)
		if err != nil {
			writeValidationErrors(w, reqID, []config.FieldError{{Path: "dry_run", Message: "must be a boolean"}})
			return
		}
		dryRun = b
	}

	reason, errMsg := parseOptionalHeader(r, "X-Plat5-Change-Reason", maxChangeReasonLen)
	if errMsg != "" {
		apierr.WriteHTTP(w, reqID, apierr.InvalidRequest(errMsg))
		return
	}
	changeRef, errMsg := parseOptionalHeader(r, "X-Plat5-Change-Ref", maxChangeRefLen)
	if errMsg != "" {
		apierr.WriteHTTP(w, reqID, apierr.InvalidRequest(errMsg))
		return
	}
	meta := &store.ChangeMetadata{Reason: reason, Ref: changeRef}

	bodyMap, bodyErr := s.parseRequestBody(r, reqID)
	if bodyErr != nil {
		apierr.WriteHTTP(w, reqID, bodyErr)
		return
	}
	if bodyMap == nil {
		writeValidationErrors(w, reqID, []config.FieldError{{Message: "the config must be an object"}})
		return
	}

	rawExp, hasExp := bodyMap["expect"]
	if hasExp {
		delete(bodyMap, "expect")
	}

	var expect *plan.Expect
	if !dryRun && hasExp {
		exp, ferr := parseExpectField(rawExp)
		if ferr != nil {
			writeValidationErrors(w, reqID, []config.FieldError{*ferr})
			return
		}
		expect = exp
	}

	checked, fieldErrs, err := config.ParseAndCheck(bodyMap)
	if err != nil {
		s.logger().ErrorContext(r.Context(), "schema check error", "error", err, "request_id", reqID)
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
		return
	}
	if len(fieldErrs) > 0 {
		writeValidationErrors(w, reqID, fieldErrs)
		return
	}

	nextServed, err := config.ServedOf(checked)
	if err != nil {
		s.logger().ErrorContext(r.Context(), "served build error", "error", err, "request_id", reqID)
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
		return
	}

	if dryRun {
		rev, current, err := s.Store.Served(r.Context())
		if err != nil {
			s.logger().ErrorContext(r.Context(), "postgres read failed", "error", err, "request_id", reqID)
			apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
			return
		}
		p, err := plan.MakePlan(r.Context(), rev, current, nextServed, s.Counts, reqID)
		if err != nil {
			writeRefused(w, reqID, err, s.logger())
			return
		}
		p.Services = checked.Services
		writeJSON(w, http.StatusOK, p)
		return
	}

	if expect == nil {
		writeValidationErrors(w, reqID, []config.FieldError{plan.MissingExpectError()})
		return
	}

	rev, current, err := s.Store.Served(r.Context())
	if err != nil {
		s.logger().ErrorContext(r.Context(), "postgres read failed", "error", err, "request_id", reqID)
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
		return
	}
	p, err := plan.ApplyPlan(r.Context(), rev, current, nextServed, expect, s.Counts, reqID)
	if err != nil {
		writeRefused(w, reqID, err, s.logger())
		return
	}
	if p.IsEmpty() {
		writeJSON(w, http.StatusOK, plan.Applied{
			Revision: rev,
			Summary:  p.Summary,
		})
		return
	}

	revActor := &store.RevisionActor{
		Type:       actor.Type,
		Issuer:     actor.Issuer,
		IssuerName: actor.IssuerName,
		Subject:    actor.Subject,
	}
	newRev, actualRev, stale, err := s.Store.ApplyRevision(
		r.Context(), expect.Revision, bodyMap, nextServed, p.Summary, reqID, revActor, meta,
	)
	if err != nil {
		s.logger().ErrorContext(r.Context(), "postgres apply failed", "error", err, "request_id", reqID)
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
		return
	}
	if stale {
		writeRefused(w, reqID, &plan.RefusedError{
			Kind:         plan.RefusedStale,
			Precondition: "revision",
			Expected:     expect.Revision,
			Actual:       actualRev,
		}, s.logger())
		return
	}

	s.Feed.Advance(newRev)
	writeJSON(w, http.StatusOK, plan.Applied{
		Revision: newRev,
		Summary:  p.Summary,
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
		s.logger().ErrorContext(r.Context(), "postgres read failed", "error", err, "request_id", reqID)
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
		return
	}
	if cur == nil {
		apierr.WriteHTTP(w, reqID, apierr.NotFound("config", "head"))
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
		s.logger().ErrorContext(r.Context(), "postgres read failed", "error", err, "request_id", reqID)
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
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
	if err != nil || rev < 1 {
		writeValidationErrors(w, reqID, []config.FieldError{{Path: "rev", Message: "must be a positive revision integer"}})
		return
	}
	found, err := s.Store.RevisionByID(r.Context(), rev)
	if err != nil {
		s.logger().ErrorContext(r.Context(), "postgres read failed", "error", err, "request_id", reqID)
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
		return
	}
	if found == nil {
		apierr.WriteHTTP(w, reqID, apierr.NotFound("revision", revStr))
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
		s.logger().ErrorContext(r.Context(), "postgres read failed", "error", err, "request_id", reqID)
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
		return
	}
	gw, err := s.Store.Replicas(r.Context(), store.ReaderGateway, replicaSeenSecs)
	if err != nil {
		s.logger().ErrorContext(r.Context(), "postgres read failed", "error", err, "request_id", reqID)
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
		return
	}
	id, err := s.Store.Replicas(r.Context(), store.ReaderIdentity, replicaSeenSecs)
	if err != nil {
		s.logger().ErrorContext(r.Context(), "postgres read failed", "error", err, "request_id", reqID)
		apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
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
		if err != nil || n < 0 {
			writeValidationErrors(w, reqID, []config.FieldError{{Path: "after", Message: "must be a non-negative integer"}})
			return
		}
		after = &n
	}

	if replica := q.Get("replica"); replica != "" && (reader == store.ReaderGateway || reader == store.ReaderIdentity) {
		var loaded int64
		if raw := q.Get("loaded"); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n < 0 {
				writeValidationErrors(w, reqID, []config.FieldError{{Path: "loaded", Message: "must be a non-negative integer"}})
				return
			}
			loaded = n
		}
		var refused *int64
		var reason *string
		if raw := q.Get("refused"); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n < 0 {
				writeValidationErrors(w, reqID, []config.FieldError{{Path: "refused", Message: "must be a non-negative integer"}})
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
			s.logger().WarnContext(r.Context(), "reader report not kept", "error", err, "replica", replica, "reader", string(reader))
		}
	}

	deadline := time.Now().Add(s.longPollWait())
	for {
		if after != nil && s.Feed.Head() == *after {
			rem := time.Until(deadline)
			if rem <= 0 || !s.Feed.WaitPast(r.Context(), *after, rem) {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}

		rev, payload, err := s.Store.CurrentFeedBytes(r.Context(), reader)
		if err != nil {
			s.logger().ErrorContext(r.Context(), "postgres feed read failed", "error", err, "request_id", reqID)
			apierr.WriteHTTP(w, reqID, apierr.ServiceUnavailable())
			return
		}
		if rev > 0 {
			// Prevent multi-replica ?after=N spin storms when another replica wrote rev
			// before our local background poller observed it.
			s.Feed.Observe(rev)
		}
		if after != nil && rev == *after {
			rem := time.Until(deadline)
			if rem <= 0 || !s.Feed.WaitPast(r.Context(), *after, rem) {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			continue
		}
		if len(payload) == 0 {
			apierr.WriteHTTP(w, reqID, apierr.NotFound("config", "head"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
		return
	}
}
