package telemetry

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
)

// PGXPoolCollector exports pgxpool connection saturation metrics to Prometheus.
type PGXPoolCollector struct {
	pool *pgxpool.Pool

	acquired        *prometheus.Desc
	idle            *prometheus.Desc
	total           *prometheus.Desc
	maxConns        *prometheus.Desc
	emptyAcquires   *prometheus.Desc
	acquireDuration *prometheus.Desc
}

// NewPGXPoolCollector creates a Prometheus Collector reporting pgxpool stats.
func NewPGXPoolCollector(pool *pgxpool.Pool, poolName string) *PGXPoolCollector {
	labels := prometheus.Labels{"pool": poolName}
	return &PGXPoolCollector{
		pool: pool,
		acquired: prometheus.NewDesc(
			"db_pool_acquired_connections",
			"Number of currently acquired connections in the PostgreSQL pool",
			nil, labels,
		),
		idle: prometheus.NewDesc(
			"db_pool_idle_connections",
			"Number of currently idle connections in the PostgreSQL pool",
			nil, labels,
		),
		total: prometheus.NewDesc(
			"db_pool_total_connections",
			"Total number of connections currently in the PostgreSQL pool",
			nil, labels,
		),
		maxConns: prometheus.NewDesc(
			"db_pool_max_connections",
			"Maximum configured connections for the PostgreSQL pool",
			nil, labels,
		),
		emptyAcquires: prometheus.NewDesc(
			"db_pool_empty_acquire_total",
			"Cumulative count of connection acquires that waited because the pool was exhausted",
			nil, labels,
		),
		acquireDuration: prometheus.NewDesc(
			"db_pool_acquire_duration_seconds_total",
			"Cumulative seconds spent acquiring connections from the PostgreSQL pool",
			nil, labels,
		),
	}
}

// RegisterPGXPoolCollector registers pool saturation metrics on reg (defaulting
// to prometheus.DefaultRegisterer when nil), ignoring AlreadyRegisteredError.
func RegisterPGXPoolCollector(reg prometheus.Registerer, pool *pgxpool.Pool, poolName string) {
	if pool == nil {
		return
	}
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	c := NewPGXPoolCollector(pool, poolName)
	if err := reg.Register(c); err != nil {
		if _, ok := err.(prometheus.AlreadyRegisteredError); !ok {
			panic(err)
		}
	}
}

func (c *PGXPoolCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.acquired
	ch <- c.idle
	ch <- c.total
	ch <- c.maxConns
	ch <- c.emptyAcquires
	ch <- c.acquireDuration
}

func (c *PGXPoolCollector) Collect(ch chan<- prometheus.Metric) {
	if c.pool == nil {
		return
	}
	st := c.pool.Stat()
	ch <- prometheus.MustNewConstMetric(c.acquired, prometheus.GaugeValue, float64(st.AcquiredConns()))
	ch <- prometheus.MustNewConstMetric(c.idle, prometheus.GaugeValue, float64(st.IdleConns()))
	ch <- prometheus.MustNewConstMetric(c.total, prometheus.GaugeValue, float64(st.TotalConns()))
	ch <- prometheus.MustNewConstMetric(c.maxConns, prometheus.GaugeValue, float64(st.MaxConns()))
	ch <- prometheus.MustNewConstMetric(c.emptyAcquires, prometheus.CounterValue, float64(st.EmptyAcquireCount()))
	ch <- prometheus.MustNewConstMetric(c.acquireDuration, prometheus.CounterValue, st.AcquireDuration().Seconds())
}
