// Package telemetry configures Plat5-format JSON slog logging, OpenTelemetry
// tracing/metrics OTLP export, and Prometheus pgxpool saturation metrics for
// plat5 Go services (control-plane, identity, audit).
package telemetry

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	otelprom "go.opentelemetry.io/contrib/bridges/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
)

// Config parameterizes Init for a Plat5 Go service.
type Config struct {
	ServiceName      string
	ServiceNamespace string
	Version          string
	Gatherer         prometheus.Gatherer
	LogWriter        io.Writer
}

// Telemetry bundles tracing, optional OTLP metrics bridge, and a Plat5-format JSON slog.Logger.
type Telemetry struct {
	tracerProvider trace.TracerProvider
	sdkProvider    *sdktrace.TracerProvider
	meterProvider  *sdkmetric.MeterProvider
	propagator     propagation.TextMapPropagator
	logger         *slog.Logger
}

// ParseLogLevel parses LOG_LEVEL (debug, info, warn/warning, error; empty -> info).
func ParseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("LOG_LEVEL is %q: want debug, info, warn, or error", raw)
	}
}

// NewLogger builds a Plat5-format JSON slog.Logger writing to w:
// timestamp (RFC3339Nano UTC), lowercase level, message, plus trace_id/span_id
// whenever ctx carries a valid OpenTelemetry SpanContext.
func NewLogger(w io.Writer, level slog.Level) *slog.Logger {
	if w == nil {
		w = os.Stdout
	}
	base := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			switch a.Key {
			case slog.TimeKey:
				a.Key = "timestamp"
				if t, ok := a.Value.Any().(time.Time); ok {
					a.Value = slog.StringValue(t.UTC().Format(time.RFC3339Nano))
				}
			case slog.MessageKey:
				a.Key = "message"
			case slog.LevelKey:
				a.Value = slog.StringValue(strings.ToLower(a.Value.String()))
			}
			return a
		},
	})
	return slog.New(&traceHandler{next: base})
}

type traceHandler struct {
	next slog.Handler
}

func (h *traceHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *traceHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r = r.Clone()
		r.AddAttrs(
			slog.String("trace_id", sc.TraceID().String()),
			slog.String("span_id", sc.SpanID().String()),
		)
	}
	return h.next.Handle(ctx, r)
}

func (h *traceHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &traceHandler{next: h.next.WithAttrs(attrs)}
}

func (h *traceHandler) WithGroup(name string) slog.Handler {
	return &traceHandler{next: h.next.WithGroup(name)}
}

// Init configures OpenTelemetry and Plat5 JSON logging per docs/reference/telemetry.md.
// Invalid telemetry or LOG_LEVEL environment variables return an error naming the variable.
func Init(ctx context.Context, cfg Config) (*Telemetry, error) {
	if cfg.ServiceName == "" {
		return nil, fmt.Errorf("telemetry: ServiceName is required")
	}
	if cfg.ServiceNamespace == "" {
		cfg.ServiceNamespace = cfg.ServiceName
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	if cfg.Gatherer == nil {
		cfg.Gatherer = prometheus.DefaultGatherer
	}
	level, err := ParseLogLevel(os.Getenv("LOG_LEVEL"))
	if err != nil {
		return nil, err
	}
	logger := NewLogger(cfg.LogWriter, level)
	slog.SetDefault(logger)

	propagator := propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
	)
	otel.SetTextMapPropagator(propagator)
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		logger.Error("telemetry error", "error_message", err.Error())
	}))

	t := &Telemetry{
		propagator: propagator,
		logger:     logger,
	}

	settings, err := parseSettings()
	if err != nil {
		return nil, err
	}

	res, err := buildResource(ctx, cfg.ServiceName, cfg.ServiceNamespace, cfg.Version)
	if err != nil {
		return nil, err
	}

	enableTraces := !settings.sdkDisabled && settings.tracesDest != nil && exporterIncludesOTLP(settings.tracesExporters, true)
	enableMetricsOTLP := !settings.sdkDisabled && settings.metricsDest != nil && exporterIncludesOTLP(settings.metricsExporters, true)

	if !enableTraces {
		tp := tracenoop.NewTracerProvider()
		otel.SetTracerProvider(tp)
		t.tracerProvider = tp
	} else {
		clientOpts := []otlptracehttp.Option{
			otlptracehttp.WithEndpoint(settings.tracesDest.host),
			otlptracehttp.WithURLPath(settings.tracesDest.path),
		}
		if settings.tracesDest.insecure {
			clientOpts = append(clientOpts, otlptracehttp.WithInsecure())
		}
		exporter, err := otlptracehttp.New(ctx, clientOpts...)
		if err != nil {
			return nil, fmt.Errorf("failed to create trace exporter: %w", err)
		}
		tp := sdktrace.NewTracerProvider(
			sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(settings.samplerRatio))),
			sdktrace.WithBatcher(exporter),
			sdktrace.WithResource(res),
		)
		otel.SetTracerProvider(tp)
		t.tracerProvider = tp
		t.sdkProvider = tp
	}

	if enableMetricsOTLP {
		metricOpts := []otlpmetrichttp.Option{
			otlpmetrichttp.WithEndpoint(settings.metricsDest.host),
			otlpmetrichttp.WithURLPath(settings.metricsDest.path),
		}
		if settings.metricsDest.insecure {
			metricOpts = append(metricOpts, otlpmetrichttp.WithInsecure())
		}
		metricExporter, err := otlpmetrichttp.New(ctx, metricOpts...)
		if err != nil {
			if t.sdkProvider != nil {
				_ = t.sdkProvider.Shutdown(ctx)
			}
			return nil, fmt.Errorf("failed to create metric exporter: %w", err)
		}
		reader := sdkmetric.NewPeriodicReader(metricExporter,
			sdkmetric.WithProducer(otelprom.NewMetricProducer(otelprom.WithGatherer(cfg.Gatherer))),
			sdkmetric.WithInterval(settings.metricExportInterval),
		)
		mp := sdkmetric.NewMeterProvider(
			sdkmetric.WithResource(res),
			sdkmetric.WithReader(reader),
		)
		otel.SetMeterProvider(mp)
		t.meterProvider = mp
	}

	return t, nil
}

// Logger returns the structured JSON logger.
func (t *Telemetry) Logger() *slog.Logger { return t.logger }

// TracerProvider returns the configured OpenTelemetry TracerProvider.
func (t *Telemetry) TracerProvider() trace.TracerProvider { return t.tracerProvider }

// Propagator returns the configured W3C TraceContext propagator.
func (t *Telemetry) Propagator() propagation.TextMapPropagator { return t.propagator }

// Shutdown flushes OTLP exporters with a fresh 5s timeout if ctx has no deadline
// or is already cancelled.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		ctx = context.Background()
	}
	flushCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var firstErr error
	if t.meterProvider != nil {
		if err := t.meterProvider.Shutdown(flushCtx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if t.sdkProvider != nil {
		if err := t.sdkProvider.Shutdown(flushCtx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ServiceInstanceID returns this replica's ID: service.instance.id from
// OTEL_RESOURCE_ATTRIBUTES, else HOSTNAME, else "<defaultServiceName>-local".
func ServiceInstanceID(defaultServiceName string) string {
	if raw := strings.TrimSpace(os.Getenv("OTEL_RESOURCE_ATTRIBUTES")); raw != "" {
		for _, entry := range strings.Split(raw, ",") {
			key, val, ok := strings.Cut(entry, "=")
			if ok && strings.TrimSpace(key) == "service.instance.id" {
				if v := strings.TrimSpace(val); v != "" {
					return v
				}
			}
		}
	}
	return getEnv("HOSTNAME", defaultServiceName+"-local")
}

func buildResource(ctx context.Context, serviceName, namespace, version string) (*resource.Resource, error) {
	defaults := []attribute.KeyValue{
		semconv.ServiceNameKey.String(serviceName),
		semconv.ServiceNamespaceKey.String(namespace),
		semconv.ServiceInstanceIDKey.String(getEnv("HOSTNAME", serviceName+"-local")),
		semconv.ServiceVersionKey.String(version),
		semconv.DeploymentEnvironmentKey.String("development"),
	}
	// WithAttributes BEFORE WithFromEnv ensures OTEL_SERVICE_NAME and
	// OTEL_RESOURCE_ATTRIBUTES override service defaults.
	// Omit WithProcessOwner (fails in CGO_ENABLED=0 distroless numeric UIDs),
	// WithProcessCommandArgs (may leak secrets), and WithProcessExecutablePath.
	return resource.New(ctx,
		resource.WithAttributes(defaults...),
		resource.WithFromEnv(),
		resource.WithProcessPID(),
		resource.WithProcessExecutableName(),
		resource.WithProcessRuntimeName(),
		resource.WithProcessRuntimeVersion(),
		resource.WithProcessRuntimeDescription(),
		resource.WithTelemetrySDK(),
	)
}

type settings struct {
	sdkDisabled          bool
	tracesExporters      []string
	metricsExporters     []string
	tracesDest           *otlpDest
	metricsDest          *otlpDest
	samplerRatio         float64
	metricExportInterval time.Duration
}

func parseSettings() (settings, error) {
	var s settings
	var err error
	if s.sdkDisabled, err = envBool("OTEL_SDK_DISABLED"); err != nil {
		return s, err
	}
	if err = checkProtocol(); err != nil {
		return s, err
	}
	if s.tracesExporters, err = envExporterList("OTEL_TRACES_EXPORTER", "otlp", "none"); err != nil {
		return s, err
	}
	if s.metricsExporters, err = envExporterList("OTEL_METRICS_EXPORTER", "otlp", "prometheus", "none"); err != nil {
		return s, err
	}
	if s.samplerRatio, err = samplerRatio(); err != nil {
		return s, err
	}
	if s.metricExportInterval, err = metricExportInterval(); err != nil {
		return s, err
	}
	if err = checkResourceAttributes(); err != nil {
		return s, err
	}
	if _, err = parseEndpoint("OTEL_EXPORTER_OTLP_ENDPOINT"); err != nil {
		return s, err
	}
	if s.tracesDest, err = resolveOTLPEndpoint("traces", "/v1/traces"); err != nil {
		return s, err
	}
	if s.metricsDest, err = resolveOTLPEndpoint("metrics", "/v1/metrics"); err != nil {
		return s, err
	}
	return s, nil
}

type otlpDest struct {
	host     string
	path     string
	insecure bool
}

func parseEndpoint(key string) (*url.URL, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return nil, nil
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%s is %q: want an http:// or https:// URL", key, v)
	}
	return u, nil
}

func resolveOTLPEndpoint(signal, defaultPath string) (*otlpDest, error) {
	u, err := parseEndpoint("OTEL_EXPORTER_OTLP_" + strings.ToUpper(signal) + "_ENDPOINT")
	if err != nil {
		return nil, err
	}
	path := ""
	if u != nil {
		path = u.Path
	} else {
		if u, err = parseEndpoint("OTEL_EXPORTER_OTLP_ENDPOINT"); err != nil || u == nil {
			return nil, err
		}
		path = strings.TrimSuffix(u.Path, "/") + defaultPath
	}
	if path == "" || path == "/" {
		path = defaultPath
	}
	return &otlpDest{
		host:     u.Host,
		path:     path,
		insecure: u.Scheme != "https",
	}, nil
}

func envExporterList(key string, allowed ...string) ([]string, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if !slices.Contains(allowed, p) {
			return nil, fmt.Errorf("%s is %q: want a comma-separated list of %s", key, raw, strings.Join(allowed, ", "))
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func exporterIncludesOTLP(list []string, defaultWhenUnset bool) bool {
	if list == nil {
		return defaultWhenUnset
	}
	return slices.Contains(list, "otlp")
}

func envBool(key string) (bool, error) {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv(key))); v {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, fmt.Errorf("%s is %q: want true or false", key, os.Getenv(key))
	}
}

func checkProtocol() error {
	for _, key := range []string{"OTEL_EXPORTER_OTLP_PROTOCOL", "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" && v != "http/protobuf" {
			return fmt.Errorf("%s is %q: only http/protobuf is supported", key, v)
		}
	}
	return nil
}

func checkResourceAttributes() error {
	raw := strings.TrimSpace(os.Getenv("OTEL_RESOURCE_ATTRIBUTES"))
	if raw == "" {
		return nil
	}
	for _, entry := range strings.Split(raw, ",") {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(key) == "" {
			return fmt.Errorf("OTEL_RESOURCE_ATTRIBUTES is %q: want key=value entries, comma-separated", raw)
		}
	}
	return nil
}

func getEnv(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func samplerRatio() (float64, error) {
	v := strings.TrimSpace(os.Getenv("OTEL_TRACES_SAMPLER_RATIO"))
	if v == "" {
		return 1, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1 {
		return 0, fmt.Errorf("OTEL_TRACES_SAMPLER_RATIO is %q: want a number from 0 to 1", v)
	}
	return f, nil
}

func metricExportInterval() (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv("OTEL_METRIC_EXPORT_INTERVAL"))
	if v == "" {
		return 60 * time.Second, nil
	}
	ms, err := strconv.Atoi(v)
	if err != nil || ms <= 0 {
		return 0, fmt.Errorf("OTEL_METRIC_EXPORT_INTERVAL is %q: want a positive number of milliseconds", v)
	}
	return time.Duration(ms) * time.Millisecond, nil
}
