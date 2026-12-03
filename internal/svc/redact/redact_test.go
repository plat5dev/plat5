package redact_test

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/plat5/internal/svc/redact"
)

func TestRedactQueryPercentEncodedAndSensitiveKeys(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"limit=10&after=01ABC", "limit=10&after=01ABC"},
		{"limit=10&sig=abc123&X-Amz-Signature=deadbeef", "limit=10&sig=REDACTED&X-Amz-Signature=REDACTED"},
		{"%73ig=secret&access_token=tok&api_key=k&ok=hello%20world", "%73ig=REDACTED&access_token=REDACTED&api_key=REDACTED&ok=hello%20world"},
		{"password=p&client_secret=s&key=k&monkey=keep", "password=REDACTED&client_secret=REDACTED&key=REDACTED&monkey=keep"},
	}
	for _, tc := range cases {
		if got := redact.RedactQuery(tc.in); got != tc.want {
			t.Errorf("RedactQuery(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHTTPServerTracerProviderRedactsSpanAttributes(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	wrapped := redact.HTTPServerTracerProvider(tp)

	_, span := wrapped.Tracer("test").Start(context.Background(), "GET /x",
		trace.WithAttributes(
			attribute.String("url.full", "http://svc/x?limit=5&%73ig=secret&token=abc"),
			attribute.String("url.query", "limit=5&%73ig=secret&token=abc"),
		),
	)
	span.End()

	ended := rec.Ended()
	if len(ended) != 1 {
		t.Fatalf("expected 1 span, got %d", len(ended))
	}
	attrs := map[string]string{}
	for _, kv := range ended[0].Attributes() {
		attrs[string(kv.Key)] = kv.Value.AsString()
	}
	if attrs["url.full"] != "http://svc/x?limit=5&%73ig=REDACTED&token=REDACTED" {
		t.Fatalf("unexpected url.full: %q", attrs["url.full"])
	}
	if attrs["url.query"] != "limit=5&%73ig=REDACTED&token=REDACTED" {
		t.Fatalf("unexpected url.query: %q", attrs["url.query"])
	}
}
