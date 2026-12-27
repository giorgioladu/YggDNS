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
// cache.go — SQLite-backed DNS cache con TTL configurabile e trust score
//
// Schema esteso rispetto alla versione precedente:
//   trust_score  — quanti peer concordi hanno confermato questa risposta
//   confirmed_by — JSON array degli IPv6 Ygg dei peer che hanno confermato
//   conflicts    — quante volte abbiamo visto risposte discordanti per questa chiave
//
// Distinzione TTL=0:
//   - Nessun RR in risposta (NXDOMAIN vuoto) → usa defaultTTL, cacha
//   - RR presente con TTL=0 esplicito         → il server dice "non cachare", rispettiamo
//
// Driver: modernc.org/sqlite — pure Go, zero CGO, zero gcc.

package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/miekg/dns"
	_ "modernc.org/sqlite"
)

// CacheDB è il wrapper attorno al database SQLite.
type CacheDB struct {
	db         *sql.DB
	mu         sync.Mutex
	maxTTL     time.Duration
	minTTLval  time.Duration
	defaultTTL time.Duration
}

// NewCacheDB apre (o crea) il database SQLite al path indicato.
//   - maxTTL    : TTL massimo memorizzabile (0 = usa il TTL della risposta)
//   - minTTLval : TTL minimo; risposte con TTL inferiore non vengono cachate (0 = disabilitato)
//   - defaultTTL: TTL di fallback per risposte SENZA RR (es. NXDOMAIN vuoto)
//                 NON viene applicato a risposte con TTL=0 esplicito
func NewCacheDB(path string, maxTTL, minTTLval, defaultTTL time.Duration) (*CacheDB, error) {
	dsn := fmt.Sprintf(
		"file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-4096)",
		path,
	)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite open: %w", err)
	}
	db.SetMaxOpenConns(1)

	if err := createSchema(db); err != nil {
		db.Close()
		return nil, err
	}

	c := &CacheDB{
		db:         db,
		maxTTL:     maxTTL,
		minTTLval:  minTTLval,
		defaultTTL: defaultTTL,
	}
	go c.cleanupLoop(60 * time.Second)
	return c, nil
}

func createSchema(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS dns_cache (
			key          TEXT    NOT NULL PRIMARY KEY,
			wire         BLOB    NOT NULL,
			expires_at   INTEGER NOT NULL,
			trust_score  INTEGER NOT NULL DEFAULT 0,
			confirmed_by TEXT    NOT NULL DEFAULT '[]',  -- JSON array di IPv6 Ygg
			conflicts    INTEGER NOT NULL DEFAULT 0,     -- anomalie rilevate
			hits         INTEGER NOT NULL DEFAULT 0,
			created_at   INTEGER NOT NULL,
			updated_at   INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_expires    ON dns_cache(expires_at);
		CREATE INDEX IF NOT EXISTS idx_trust      ON dns_cache(trust_score);
	`)
	return err
}

// cacheKey costruisce la chiave univoca normalizzata per una query DNS.
func cacheKey(qname string, qtype uint16) string {
	return fmt.Sprintf("%s|%d", dns.CanonicalName(qname), qtype)
}

// ── ttl resolution ────────────────────────────────────────────────────────────

// ttlResult distingue i tre stati possibili del TTL di una risposta.
type ttlResult struct {
	value       uint32
	isExplicit  bool // true = TTL viene da un RR; false = nessun RR trovato
	isZeroExpl  bool // true = RR presente ma con TTL=0 esplicito → non cachare
}

// resolveTTL esamina la risposta e determina il TTL da usare per la cache.
// Distingue tra:
//   - Nessun RR (NXDOMAIN vuoto): usa defaultTTL
//   - RR con TTL > 0: usa quel TTL
//   - RR con TTL = 0 esplicito: non cachare (il server lo ha richiesto)
func (c *CacheDB) resolveTTL(resp *dns.Msg) ttlResult {
	raw, hasRR := minTTLFromRR(resp)

	if !hasRR {
		// NXDOMAIN vuoto o risposta senza RR semantici → usa defaultTTL
		return ttlResult{value: uint32(c.defaultTTL.Seconds()), isExplicit: false}
	}

	if raw == 0 {
		// TTL=0 esplicito nel RR → il server dice "non cachare"
		return ttlResult{value: 0, isExplicit: true, isZeroExpl: true}
	}

	return ttlResult{value: raw, isExplicit: true}
}

// ── Get ───────────────────────────────────────────────────────────────────────

// CacheEntry è la entry completa letta dalla cache, utile per la logica di trust.
type CacheEntry struct {
	Msg         *dns.Msg
	TrustScore  int
	ConfirmedBy []string
	Conflicts   int
}

// Get cerca una risposta valida in cache.
// Restituisce nil se non trovata, scaduta, o trust insufficiente rispetto alla soglia.
// Get cerca una risposta valida in cache.
func (c *CacheDB) Get(req *dns.Msg) *CacheEntry {
	if len(req.Question) == 0 { return nil }
	q := req.Question[0]
	key := cacheKey(q.Name, q.Qtype)
	now := time.Now().Unix()

	var wire []byte
	var expiresAt int64
	var trustScore, conflicts int
	var confirmedByJSON string

	// Usiamo QueryRow senza lock manuale, sql.DB è thread-safe
	err := c.db.QueryRow(`
		SELECT wire, expires_at, trust_score, confirmed_by, conflicts
		FROM dns_cache
		WHERE key = ? AND expires_at > ?
	`, key, now).Scan(&wire, &expiresAt, &trustScore, &confirmedByJSON, &conflicts)

	if err != nil { return nil } // Include sql.ErrNoRows

	// Update hits asincrono per non bloccare la risoluzione DNS
	go func(k string) {
		_, _ = c.db.Exec(`UPDATE dns_cache SET hits = hits + 1 WHERE key = ?`, k)
	}(key)

	resp := new(dns.Msg)
	if err := resp.Unpack(wire); err != nil { return nil }

	remaining := uint32(expiresAt - now)
	adjustTTL(resp, remaining)
	resp.Id = req.Id

	var confirmedBy []string
	_ = json.Unmarshal([]byte(confirmedByJSON), &confirmedBy)

	return &CacheEntry{
		Msg:         resp,
		TrustScore:  trustScore,
		ConfirmedBy: confirmedBy,
		Conflicts:   conflicts,
	}
}

// ── Set ───────────────────────────────────────────────────────────────────────

// SetOptions contiene i metadati di trust da salvare insieme alla risposta.
type SetOptions struct {
	TrustScore  int
	ConfirmedBy []string
	HasConflict bool
}

// Set memorizza (o aggiorna) una risposta DNS in cache con i metadati di trust.
// Rispetta la distinzione TTL=0 esplicito vs assenza di RR.
func (c *CacheDB) Set(req *dns.Msg, resp *dns.Msg, opts SetOptions) {
	if len(req.Question) == 0 || resp == nil {
		return
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return
	}

	q := req.Question[0]
	key := cacheKey(q.Name, q.Qtype)

	// ── Risoluzione TTL con distinzione esplicita ──
	ttlRes := c.resolveTTL(resp)

	if ttlRes.isZeroExpl {
		// TTL=0 esplicito: il server autoritativo ha richiesto di non cachare.
		log.Printf("[cache] TTL=0 esplicito per %s — non cachata (server request)", q.Name)
		return
	}

	ttl := ttlRes.value

	// Limiti min/max solo per TTL da RR reali, non per il defaultTTL.
	if ttlRes.isExplicit {
		if c.minTTLval > 0 && time.Duration(ttl)*time.Second < c.minTTLval {
			log.Printf("[cache] TTL %ds sotto il minimo %s — non cachata: %s", ttl, c.minTTLval, q.Name)
			return
		}
	}
	if c.maxTTL > 0 && time.Duration(ttl)*time.Second > c.maxTTL {
		ttl = uint32(c.maxTTL.Seconds())
	}
	if ttl == 0 {
		return
	}

	// Applica il moltiplicatore di trust al TTL.
	if opts.TrustScore > 0 {
		ttl = TrustAdjustedTTL(ttl, opts.TrustScore)
	}

	wire, err := resp.Pack()
	if err != nil {
		log.Printf("[cache] Pack error: %v", err)
		return
	}

	confirmedByJSON, _ := json.Marshal(opts.ConfirmedBy)
	conflictDelta := 0
	if opts.HasConflict {
		conflictDelta = 1
	}

	now := time.Now()
	expiresAt := now.Unix() + int64(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()

	_, err = c.db.Exec(`
		INSERT INTO dns_cache
			(key, wire, expires_at, trust_score, confirmed_by, conflicts, hits, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			wire         = excluded.wire,
			expires_at   = excluded.expires_at,
			trust_score  = excluded.trust_score,
			confirmed_by = excluded.confirmed_by,
			conflicts    = dns_cache.conflicts + ?,
			hits         = 0,
			updated_at   = excluded.updated_at
	`, key, wire, expiresAt,
		opts.TrustScore, string(confirmedByJSON), conflictDelta,
		now.Unix(), now.Unix(),
		conflictDelta,
	)
	if err != nil {
		log.Printf("[cache] Set error: %v", err)
	}
}

// ── Stats ─────────────────────────────────────────────────────────────────────

// CacheStats contiene statistiche aggregate sulla cache.
type CacheStats struct {
	TotalEntries  int64
	TotalHits     int64
	ExpiredCount  int64
	TrustedCount  int64 // entry con trust_score >= soglia
	ConflictCount int64 // entry che hanno avuto almeno un conflitto
}

func (c *CacheDB) Stats(minTrust int) CacheStats {
	var s CacheStats
	now := time.Now().Unix()
	_ = c.db.QueryRow(`
		SELECT
			COUNT(*),
			COALESCE(SUM(hits), 0),
			SUM(CASE WHEN trust_score >= ? THEN 1 ELSE 0 END),
			SUM(CASE WHEN conflicts > 0 THEN 1 ELSE 0 END)
		FROM dns_cache WHERE expires_at > ?`, minTrust, now,
	).Scan(&s.TotalEntries, &s.TotalHits, &s.TrustedCount, &s.ConflictCount)
	_ = c.db.QueryRow(`SELECT COUNT(*) FROM dns_cache WHERE expires_at <= ?`, now).
		Scan(&s.ExpiredCount)
	return s
}

// Close chiude il database.
func (c *CacheDB) Close() error { return c.db.Close() }

// cleanupLoop rimuove periodicamente le righe scadute e fa checkpoint WAL.
func (c *CacheDB) cleanupLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now().Unix()
		c.mu.Lock()
		res, err := c.db.Exec(`DELETE FROM dns_cache WHERE expires_at <= ?`, now)
		if err != nil {
			c.mu.Unlock()
			log.Printf("[cache] cleanup error: %v", err)
			continue
		}
		_, _ = c.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		c.mu.Unlock()
		if n, _ := res.RowsAffected(); n > 0 {
			log.Printf("[cache] cleanup: rimossi %d record scaduti", n)
		}
	}
}

// ── helpers ───────────────────────────────────────────────────────────────────

// minTTLFromRR calcola il TTL minimo tra tutti gli RR semantici.
// Restituisce (0, false) se non ci sono RR, (ttl, true) altrimenti.
// TTL=0 con hasRR=true significa TTL esplicito zero nel record.
func minTTLFromRR(msg *dns.Msg) (ttl uint32, hasRR bool) {
	const maxUint32 = ^uint32(0)
	min := maxUint32
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			if t := rr.Header().Ttl; t < min {
				min = t
			}
			hasRR = true
		}
	}
	if !hasRR {
		return 0, false
	}
	return min, true
}

func adjustTTL(msg *dns.Msg, remaining uint32) {
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype != dns.TypeOPT {
				rr.Header().Ttl = remaining
			}
		}
	}
}
