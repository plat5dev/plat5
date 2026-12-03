package metrics

import (
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	svctelem "github.com/plat5dev/plat5/internal/svc/telemetry"
)

const (
	dbSystemName = "postgresql"
	dbNamespace  = "identity"
)

var (
	initOnce           sync.Once
	requestDuration    *prometheus.HistogramVec
	requestsTotal      *prometheus.CounterVec
	nodeOps            *prometheus.CounterVec
	evaluations        *prometheus.CounterVec
	configRevision     prometheus.Gauge
	xidXminLag         prometheus.Gauge
	dbOpsTotal         *prometheus.CounterVec
	dbOpsErrors        *prometheus.CounterVec
	dbOpsDuration      *prometheus.HistogramVec
	authorizerRequests *prometheus.CounterVec
	authorizerDuration *prometheus.HistogramVec
)

// Init registers service metrics on the default Prometheus registry.
func Init() {
	initOnce.Do(func() {
		requestDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "http_request_duration_seconds",
			Help:    "HTTP request latency observed by the identity service",
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
		}, []string{"route", "method"})

		requestsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Total HTTP requests handled by the identity service",
		}, []string{"route", "method", "status"})

		nodeOps = prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "node_operations_total",
			Help: "Node lifecycle changes by operation, one per node",
		}, []string{"operation"})

		evaluations = prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "access_evaluations_total",
			Help: "Access evaluations answered, by decision",
		}, []string{"decision"})

		configRevision = prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "identity_config_revision",
			Help: "Current control-plane config revision loaded by identity",
		})

		xidXminLag = prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "identity_xid_xmin_lag",
			Help: "Difference between pg_snapshot_xmax and pg_snapshot_xmin observed by identity (in-flight xid visibility lag)",
		})

		dbLabels := []string{"db_system_name", "db_operation_name", "db_namespace"}

		dbOpsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "db_operations_total",
			Help: "Total database operations",
		}, dbLabels)

		dbOpsErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "db_operation_errors_total",
			Help: "Total failed database operations",
		}, dbLabels)

		dbOpsDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "db_operation_duration_seconds",
			Help:    "Database operation duration in seconds",
			Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1},
		}, dbLabels)

		authorizerRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "authorizer_requests_total",
			Help: "Outbound AuthZEN PDP requests by authorizer, operation and result",
		}, []string{"authorizer", "operation", "result"})

		authorizerDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "authorizer_duration_seconds",
			Help:    "Outbound AuthZEN PDP request latency in seconds",
			Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5},
		}, []string{"authorizer", "operation"})

		prometheus.MustRegister(
			requestDuration,
			requestsTotal,
			nodeOps,
			evaluations,
			configRevision,
			xidXminLag,
			dbOpsTotal,
			dbOpsErrors,
			dbOpsDuration,
			authorizerRequests,
			authorizerDuration,
		)
	})
}

func RegisterPoolMetrics(pool *pgxpool.Pool) {
	Init()
	svctelem.RegisterPGXPoolCollector(prometheus.DefaultRegisterer, pool, "identity")
}

func Handler() http.Handler {
	Init()
	return promhttp.Handler()
}

func ObserveRequest(route, method string, status int, duration time.Duration) {
	Init()
	if route == "" {
		route = "unknown"
	}
	if method == "" {
		method = "UNKNOWN"
	}
	requestsTotal.WithLabelValues(route, method, fmt.Sprintf("%d", status)).Inc()
	requestDuration.WithLabelValues(route, method).Observe(duration.Seconds())
}

func SetConfigRevision(rev int64) {
	Init()
	configRevision.Set(float64(rev))
}

func SetXidXminLag(lag float64) {
	Init()
	if lag < 0 {
		lag = 0
	}
	xidXminLag.Set(lag)
}

func RecordNodeOps(operation string, n int) {
	Init()
	nodeOps.WithLabelValues(operation).Add(float64(n))
}

func RecordEvaluations(decisions []bool) {
	Init()
	for _, d := range decisions {
		evaluations.WithLabelValues(strconv.FormatBool(d)).Inc()
	}
}

func RecordDBOperation(operation string, duration time.Duration, err error) {
	Init()
	if operation == "" {
		operation = "unknown"
	}
	labels := []string{dbSystemName, operation, dbNamespace}
	dbOpsTotal.WithLabelValues(labels...).Inc()
	dbOpsDuration.WithLabelValues(labels...).Observe(duration.Seconds())
	if err != nil {
		dbOpsErrors.WithLabelValues(labels...).Inc()
	}
}

func RecordAuthorizerRequest(authorizer, operation, result string, duration time.Duration) {
	Init()
	authorizerRequests.WithLabelValues(authorizer, operation, result).Inc()
	authorizerDuration.WithLabelValues(authorizer, operation).Observe(duration.Seconds())
}
