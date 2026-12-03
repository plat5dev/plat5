// Package redact strips sensitive query parameter values from logs and
// OpenTelemetry HTTP server spans.
package redact

import (
	"context"
	"net/url"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/embedded"
)

// exactRedactedKeys are query keys whose values url.query must never carry
// (docs/reference/telemetry.md, HTTP server spans).
var exactRedactedKeys = map[string]bool{
	"sig":                  true,
	"signature":            true,
	"awsaccesskeyid":       true,
	"x-amz-signature":      true,
	"x-amz-credential":     true,
	"x-amz-security-token": true,
	"x-goog-signature":     true,
}

func isSensitiveKey(rawKey string) bool {
	decoded, err := url.QueryUnescape(rawKey)
	if err != nil {
		// Malformed percent-encoding in key: inspect raw key conservatively.
		decoded = rawKey
	}
	lk := strings.ToLower(decoded)
	if exactRedactedKeys[lk] {
		return true
	}
	return strings.Contains(lk, "token") ||
		strings.Contains(lk, "secret") ||
		strings.Contains(lk, "password") ||
		strings.Contains(lk, "api_key") ||
		strings.Contains(lk, "apikey") ||
		lk == "key"
}

// RedactQuery returns the query string with sensitive key values replaced by
// REDACTED, decoding percent-encoded keys before matching so %73ig cannot bypass
// redaction while preserving non-sensitive parameters verbatim.
func RedactQuery(query string) string {
	if query == "" {
		return ""
	}
	parts := strings.Split(query, "&")
	for i, part := range parts {
		key, _, ok := strings.Cut(part, "=")
		if ok && isSensitiveKey(key) {
			parts[i] = key + "=REDACTED"
		}
	}
	return strings.Join(parts, "&")
}

// HTTPServerTracerProvider wraps an OpenTelemetry TracerProvider so HTTP server
// spans never carry unredacted sensitive query parameters in url.full or url.query.
func HTTPServerTracerProvider(tp trace.TracerProvider) trace.TracerProvider {
	return &redactingProvider{inner: tp}
}

type redactingProvider struct {
	embedded.TracerProvider
	inner trace.TracerProvider
}

func (p *redactingProvider) Tracer(name string, opts ...trace.TracerOption) trace.Tracer {
	return &redactingTracer{inner: p.inner.Tracer(name, opts...)}
}

type redactingTracer struct {
	embedded.Tracer
	inner trace.Tracer
}

func (t *redactingTracer) Start(ctx context.Context, name string, opts ...trace.SpanStartOption) (context.Context, trace.Span) {
	cfg := trace.NewSpanStartConfig(opts...)
	rebuilt := []trace.SpanStartOption{
		trace.WithAttributes(redactURLAttributes(cfg.Attributes())...),
		trace.WithSpanKind(cfg.SpanKind()),
		trace.WithLinks(cfg.Links()...),
	}
	if cfg.NewRoot() {
		rebuilt = append(rebuilt, trace.WithNewRoot())
	}
	if ts := cfg.Timestamp(); !ts.IsZero() {
		rebuilt = append(rebuilt, trace.WithTimestamp(ts))
	}
	return t.inner.Start(ctx, name, rebuilt...)
}

func redactURLAttributes(attrs []attribute.KeyValue) []attribute.KeyValue {
	full := ""
	for _, kv := range attrs {
		if kv.Key == "url.full" {
			full = kv.Value.AsString()
		}
	}
	base, query, hasQuery := strings.Cut(full, "?")
	out := make([]attribute.KeyValue, 0, len(attrs))
	for _, kv := range attrs {
		switch kv.Key {
		case "url.query":
			continue
		case "url.full":
			if hasQuery {
				kv = attribute.String("url.full", base+"?"+RedactQuery(query))
			}
		}
		out = append(out, kv)
	}
	if hasQuery && query != "" {
		out = append(out, attribute.String("url.query", RedactQuery(query)))
	}
	return out
}
