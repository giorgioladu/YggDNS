// yggdns v1.03
/*
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 * 
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * 
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 * MA 02110-1301, USA.
 * 
 */
// metrics.go — Prometheus metrics per yggdns
//
// Espone un endpoint HTTP /metrics su una porta configurabile (default 9153,
// la stessa porta convenzionale usata da CoreDNS per Prometheus).
//
// Metriche esposte:
//   yggdns_queries_total          counter  per (type, format, result)
//   yggdns_query_duration_seconds histogram latenza end-to-end per query
//   yggdns_cache_hits_total       counter  richieste servite dalla cache
//   yggdns_cache_misses_total     counter  richieste non in cache
//   yggdns_cache_entries          gauge    entry attive in cache
//   yggdns_upstream_errors_total  counter  errori di forward verso nodi Ygg / bypass
//   yggdns_bypass_queries_total   counter  query girate al bypass NS

package main

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics raggruppa tutti i collector Prometheus di yggdns.
type Metrics struct {
	queriesTotal         *prometheus.CounterVec
	queryDuration        *prometheus.HistogramVec
	cacheHitsTotal       prometheus.Counter
	cacheMissesTotal     prometheus.Counter
	cacheEntries         prometheus.Gauge
	upstreamErrorsTotal  *prometheus.CounterVec
	bypassQueriesTotal   prometheus.Counter
}

// NewMetrics registra i collector e avvia il server HTTP /metrics.
// metricsAddr è nel formato "host:port" (es. ":9153").
func NewMetrics(metricsAddr string) *Metrics {
	// Assicurati che metricsAddr diventi esplicitamente "127.0.0.1:9153" o ":9153"
		if metricsAddr == "127.0.0.1" {
			metricsAddr = "127.0.0.1:9153"
		}
	m := &Metrics{
		// ── query counter ────────────────────────────────────────────────────
		queriesTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "yggdns_queries_total",
				Help: "Numero totale di query DNS ricevute.",
			},
			// type: "ygg" | "bypass" | "empty"
			// format: "STRAIGHT" | "BASE32" | "DASHED" | "none"
			// result: "ok" | "timeout" | "error" | "cached"
			[]string{"type", "format", "result"},
		),

		// ── latency histogram ────────────────────────────────────────────────
		queryDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "yggdns_query_duration_seconds",
				Help:    "Latenza end-to-end delle query DNS (incluso forward upstream).",
				Buckets: []float64{.001, .005, .010, .025, .050, .100, .250, .500, 1, 2.5, 5},
			},
			[]string{"type"}, // "ygg" | "bypass" | "cached"
		),

		// ── cache counters ───────────────────────────────────────────────────
		cacheHitsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "yggdns_cache_hits_total",
			Help: "Query servite dalla cache SQLite.",
		}),
		cacheMissesTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "yggdns_cache_misses_total",
			Help: "Query non trovate in cache (cache miss).",
		}),
		cacheEntries: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "yggdns_cache_entries",
			Help: "Numero di entry attive (non scadute) nella cache SQLite.",
		}),

		// ── upstream errors ──────────────────────────────────────────────────
		upstreamErrorsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "yggdns_upstream_errors_total",
				Help: "Errori di forward verso nodi Yggdrasil o bypass NS.",
			},
			[]string{"reason"}, // "timeout" | "network" | "other"
		),

		// ── bypass counter ───────────────────────────────────────────────────
		bypassQueriesTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "yggdns_bypass_queries_total",
			Help: "Query non-Ygg girate al bypass nameserver.",
		}),
	}

	// Registra tutto nel registry di default.
	prometheus.MustRegister(
		m.queriesTotal,
		m.queryDuration,
		m.cacheHitsTotal,
		m.cacheMissesTotal,
		m.cacheEntries,
		m.upstreamErrorsTotal,
		m.bypassQueriesTotal,
	)

	// Avvia il server HTTP in background.
	go func() {
		mux := http.NewServeMux()
		mux.Handle("/metrics", promhttp.Handler())
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintln(w, "ok")
		})
		log.Printf("[metrics] HTTP server su http://%s/metrics", metricsAddr)
		srv := &http.Server{
			Addr:         metricsAddr,
			Handler:      mux,
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 10 * time.Second,
		}
		if err := srv.ListenAndServe(); err != nil {
			log.Printf("[metrics] server error: %v", err)
		}
	}()

	return m
}

// ── metodi helper chiamati da handleQuery ─────────────────────────────────────

func (m *Metrics) RecordCacheHit(queryType string, d time.Duration) {
	m.cacheHitsTotal.Inc()
	m.queriesTotal.WithLabelValues(queryType, "none", "cached").Inc()
	m.queryDuration.WithLabelValues("cached").Observe(d.Seconds())
}

func (m *Metrics) RecordCacheMiss() {
	m.cacheMissesTotal.Inc()
}

func (m *Metrics) RecordYggQuery(format, result string, d time.Duration) {
	m.queriesTotal.WithLabelValues("ygg", format, result).Inc()
	m.queryDuration.WithLabelValues("ygg").Observe(d.Seconds())
}

func (m *Metrics) RecordBypassQuery(result string, d time.Duration) {
	m.bypassQueriesTotal.Inc()
	m.queriesTotal.WithLabelValues("bypass", "none", result).Inc()
	m.queryDuration.WithLabelValues("bypass").Observe(d.Seconds())
}

func (m *Metrics) RecordEmptyResponse() {
	m.queriesTotal.WithLabelValues("empty", "none", "ok").Inc()
}

func (m *Metrics) RecordUpstreamError(reason string) {
	m.upstreamErrorsTotal.WithLabelValues(reason).Inc()
}

// UpdateCacheEntries aggiorna la gauge con il numero di entry attive.
// Va chiamata periodicamente (es. ogni 30s) da un goroutine dedicato.
func (m *Metrics) UpdateCacheEntries(count int64) {
	m.cacheEntries.Set(float64(count))
}
