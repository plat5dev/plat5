package telemetry

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/plat5/internal/svc/redact"
	svctelem "github.com/plat5dev/plat5/internal/svc/telemetry"
)

// Version is set at build time via -ldflags.
var Version = "dev"

var (
	httpRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Total HTTP requests processed by control-plane",
		},
		[]string{"route", "method", "status"},
	)
	httpRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "http_request_duration_seconds",
			Help:    "HTTP request latency as observed by control-plane",
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0},
		},
		[]string{"route", "method"},
	)
	authFailuresTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "control_plane_auth_failures_total",
			Help: "Total failed control-plane admin API auth attempts",
		},
		[]string{"reason"},
	)
	jwksRefreshTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "control_plane_jwks_refresh_total",
			Help: "Total JWKS refresh attempts by issuer and result",
		},
		[]string{"issuer", "result"},
	)
	configRevisionGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "control_plane_config_revision",
			Help: "Current head config revision served by control-plane",
		},
	)
)

func init() {
	prometheus.MustRegister(
		httpRequestsTotal,
		httpRequestDuration,
		authFailuresTotal,
		jwksRefreshTotal,
		configRevisionGauge,
	)
}

func RecordRequest(route, method string, status int, durationSecs float64) {
	httpRequestsTotal.WithLabelValues(route, method, strconv.Itoa(status)).Inc()
	httpRequestDuration.WithLabelValues(route, method).Observe(durationSecs)
}

func RecordAuthFailure(reason string) {
	authFailuresTotal.WithLabelValues(reason).Inc()
}

func RecordJWKSRefresh(issuer, result string) {
	jwksRefreshTotal.WithLabelValues(issuer, result).Inc()
}

func SetConfigRevision(rev int64) {
	configRevisionGauge.Set(float64(rev))
}

func RegisterPoolMetrics(pool *pgxpool.Pool) {
	svctelem.RegisterPGXPoolCollector(prometheus.DefaultRegisterer, pool, "control_plane")
}

func MetricsHandler() http.Handler {
	return promhttp.Handler()
}

// RedactQuery masks sensitive query parameter values for logs and traces.
func RedactQuery(raw string) string {
	return redact.RedactQuery(raw)
}

// Telemetry wraps the shared Plat5 service telemetry instance.
type Telemetry struct {
	inner  *svctelem.Telemetry
	Logger *slog.Logger
	Tracer trace.Tracer
}

// Init configures structured JSON logging, W3C trace propagation, and optional OTLP export.
func Init(ctx context.Context) (*Telemetry, error) {
	inner, err := svctelem.Init(ctx, svctelem.Config{
		ServiceName:      "control-plane",
		ServiceNamespace: "control-plane",
		Version:          Version,
		Gatherer:         prometheus.DefaultGatherer,
	})
	if err != nil {
		return nil, err
	}
	return &Telemetry{
		inner:  inner,
		Logger: inner.Logger(),
		Tracer: inner.TracerProvider().Tracer("control-plane"),
	}, nil
}

func (t *Telemetry) Shutdown(ctx context.Context) error {
	if t == nil || t.inner == nil {
		return nil
	}
	return t.inner.Shutdown(ctx)
}
