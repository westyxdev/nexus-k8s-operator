package controller

import (
	"github.com/prometheus/client_golang/prometheus"
	crmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	syncTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nexus_operator_sync_total",
			Help: "Total number of NexusSecret sync attempts by result.",
		},
		[]string{"namespace", "name", "result"},
	)

	syncErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nexus_operator_sync_errors_total",
			Help: "Total number of NexusSecret sync errors by reason.",
		},
		[]string{"namespace", "name", "reason"},
	)

	syncDurationSeconds = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "nexus_operator_sync_duration_seconds",
			Help:    "Duration of NexusSecret sync operations in seconds.",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"namespace", "name"},
	)

	streamConnected = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "nexus_operator_stream_connected",
			Help: "Whether the live SSE stream for a NexusSecret is currently connected (1 or 0).",
		},
		[]string{"namespace", "name"},
	)
)

func init() {
	crmetrics.Registry.MustRegister(
		syncTotal,
		syncErrorsTotal,
		syncDurationSeconds,
		streamConnected,
	)
}
