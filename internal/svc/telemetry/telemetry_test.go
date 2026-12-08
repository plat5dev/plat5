package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/trace"
)

func TestLoggerFormatTraceInjectionAndLogLevel(t *testing.T) {
	var buf bytes.Buffer
	lvl, err := ParseLogLevel("warn")
	if err != nil || lvl != slog.LevelWarn {
		t.Fatalf("ParseLogLevel(warn) = (%v, %v)", lvl, err)
	}
	if _, err := ParseLogLevel("verbose"); err == nil {
		t.Fatal("expected error for invalid LOG_LEVEL")
	}

	logger := NewLogger(&buf, slog.LevelInfo)
	logger.Debug("suppressed")
	if buf.Len() != 0 {
		t.Fatalf("debug should be suppressed at info level, got %s", buf.String())
	}

	tid, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	sid, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    tid,
		SpanID:     sid,
		TraceFlags: trace.FlagsSampled,
	}))
	logger.InfoContext(ctx, "hello", "k", "v")

	var row map[string]any
	if err := json.Unmarshal(buf.Bytes(), &row); err != nil {
		t.Fatalf("invalid json log: %v (%s)", err, buf.String())
	}
	if row["level"] != "info" || row["message"] != "hello" || row["trace_id"] != tid.String() || row["span_id"] != sid.String() {
		t.Fatalf("unexpected log fields: %+v", row)
	}
	if _, ok := row["timestamp"].(string); !ok {
		t.Fatalf("missing timestamp: %+v", row)
	}
}

func TestSamplerRatioRejectsNaNAndInf(t *testing.T) {
	for _, bad := range []string{"NaN", "nan", "Inf", "+Inf", "-Inf", "-0.1", "1.5", "abc"} {
		t.Setenv("OTEL_TRACES_SAMPLER_RATIO", bad)
		if _, err := samplerRatio(); err == nil {
			t.Fatalf("expected error for OTEL_TRACES_SAMPLER_RATIO=%q", bad)
		}
	}
	for _, good := range []string{"", "0", "0.25", "1"} {
		t.Setenv("OTEL_TRACES_SAMPLER_RATIO", good)
		if _, err := samplerRatio(); err != nil {
			t.Fatalf("unexpected error for %q: %v", good, err)
		}
	}
}

func TestBuildResourceHonorsEnvOverrideAndOmitsSensitiveProcessAttrs(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "custom-svc")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment=production,service.instance.id=pod-42")
	res, err := buildResource(context.Background(), "identity", "identity", "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	attrs := map[string]string{}
	for _, kv := range res.Attributes() {
		attrs[string(kv.Key)] = kv.Value.String()
	}
	if attrs["service.name"] != "custom-svc" {
		t.Fatalf("OTEL_SERVICE_NAME must override default, got %q", attrs["service.name"])
	}
	if attrs["deployment.environment"] != "production" {
		t.Fatalf("deployment.environment = %q, want production", attrs["deployment.environment"])
	}
	if attrs["service.version"] != "v1.2.3" {
		t.Fatalf("service.version = %q, want v1.2.3", attrs["service.version"])
	}
	for _, forbidden := range []string{"process.owner", "process.command_args", "process.executable.path"} {
		if _, exists := attrs[forbidden]; exists {
			t.Fatalf("forbidden process attr %q leaked into resource", forbidden)
		}
	}
	if got := ServiceInstanceID("identity"); got != "pod-42" {
		t.Fatalf("ServiceInstanceID = %q, want pod-42", got)
	}
}

func TestInitRejectsInvalidTelemetryVars(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")
	_, err := Init(context.Background(), Config{ServiceName: "audit"})
	if err == nil || !strings.Contains(err.Error(), "OTEL_EXPORTER_OTLP_PROTOCOL") {
		t.Fatalf("expected protocol error, got %v", err)
	}
}
