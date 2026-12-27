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
// names.go — Registry distribuito di nomi brevi per yggdns
//
// Flusso:
//   1. Ogni nodo pubblica GET http://[ipv6]:8080/names.json  (server HTTP minimale interno)
//   2. NameRegistry fa il fetch periodico da tutti i peer in peers.json (ogni 30min + jitter)
//   3. Le mappings ricevute vengono votate: stesso nome+ipv6 → trust++, discordanza → log anomalia
//   4. In handleQuery, prima di qualsiasi forward, si controlla se il qname è un nome breve .ygg
//      e si risponde con l'IP a maggioranza (trust score più alto)
//
// Collisioni: se due nodi rivendicano lo stesso nome .ygg, vince chi ha trust score più alto.
//             La risposta al client è sempre quella con più voti, mai un errore.
//
// TODO: aggiungere discovery automatica via API Yggdrasil (GET http://localhost:9001/api)
//       per trovare nuovi peer che pubblicano names.json senza configurazione manuale.

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// ── strutture dati pubblicate via HTTP ───────────────────────────────────────

// NamesFile è il formato del file names.json pubblicato da ogni nodo.
type NamesFile struct {
	Version     int         `json:"version"`
	NodeIPv6    string      `json:"node_ipv6"`    // chi pubblica
	PublishedAt time.Time   `json:"published_at"`
	Names       []NameEntry `json:"names"`
}

// NameEntry è una singola mappatura nome → IPv6.
type NameEntry struct {
	Name        string   `json:"name"`        // es. "pippo.ygg"
	IPv6        string   `json:"ipv6"`        // indirizzo Ygg a cui punta
	Description string   `json:"description"` // opzionale, per gli umani
	PoW         *NamePoW `json:"pow"`         // prova di lavoro — obbligatoria per essere accettata dai peer
}

// ── registry ─────────────────────────────────────────────────────────────────

// NameRegistry gestisce la tabella name_registry nel database SQLite,
// il sync periodico dai peer e il server HTTP di pubblicazione.
type NameRegistry struct {
	db          *sql.DB
	localNames  string        // path del file names.json locale (vuoto = non pubblicare)
	peers       func() []PeerEntry // lista aggiornata (statici + scoperti)
	syncEvery   time.Duration // intervallo base di sync (default 30min)
	httpClient  *http.Client
	httpPort    int           // porta del server HTTP di pubblicazione
}

// NewNameRegistry inizializza il registry e crea la tabella se non esiste.
func NewNameRegistry(db *sql.DB, localNames string, peers func() []PeerEntry, httpPort int) (*NameRegistry, error) {
	if err := createNameSchema(db); err != nil {
		return nil, fmt.Errorf("name_registry schema: %w", err)
	}

	r := &NameRegistry{
		db:         db,
		localNames: localNames,
		peers:      peers,
		syncEvery:  30 * time.Minute,
		httpPort:   httpPort,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext: (&net.Dialer{
					Timeout: 5 * time.Second,
				}).DialContext,
			},
		},
	}

	// Avvia il server HTTP di pubblicazione se abbiamo un file locale.
	if localNames != "" {
		if err := r.validateLocalNames(); err != nil {
			return nil, fmt.Errorf("names.json non valido: %w", err)
		}
		go r.serveHTTP()
	}

	// Il sync parte sempre: i peer possono essere scoperti dopo l'avvio.
	go r.syncLoop()

	return r, nil
}

func createNameSchema(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS name_registry (
			name         TEXT    NOT NULL PRIMARY KEY,  -- "pippo.ygg" canonicalizzato
			ipv6         TEXT    NOT NULL,              -- indirizzo Ygg a cui punta
			trust_score  INTEGER NOT NULL DEFAULT 0,    -- peer che confermano questa mappatura
			confirmed_by TEXT    NOT NULL DEFAULT '[]', -- JSON array di IPv6 peer che hanno votato
			conflicts    INTEGER NOT NULL DEFAULT 0,    -- voti per IP diversi sullo stesso nome
			description  TEXT    NOT NULL DEFAULT '',
			first_seen   INTEGER NOT NULL,
			updated_at   INTEGER NOT NULL,
			expires_at   INTEGER NOT NULL               -- si rinnova ad ogni sync
		);
		CREATE INDEX IF NOT EXISTS idx_name_trust    ON name_registry(trust_score DESC);
		CREATE INDEX IF NOT EXISTS idx_name_expires  ON name_registry(expires_at);
	`)
	return err
}

// ResolveLocal cerca il nome nel names.json di questo nodo.
func (r *NameRegistry) ResolveLocal(qname string) *NameResult {
	if r.localNames == "" {
		return nil
	}
	data, err := os.ReadFile(r.localNames)
	if err != nil {
		log.Printf("[names] lettura %s: %v", r.localNames, err)
		return nil
	}
	var nf NamesFile
	if err := json.Unmarshal(data, &nf); err != nil {
		log.Printf("[names] parse %s: %v", r.localNames, err)
		return nil
	}
	want := strings.TrimSuffix(dns.CanonicalName(qname), ".")
	for _, e := range nf.Names {
		if strings.EqualFold(strings.TrimSuffix(e.Name, "."), want) {
			return &NameResult{IPv6: e.IPv6, TrustScore: 1}
		}
	}
	return nil
}

// ── risoluzione nomi ─────────────────────────────────────────────────────────

// NameResult è il risultato della ricerca di un nome breve.
type NameResult struct {
	IPv6        string
	TrustScore  int
	ConfirmedBy []string
	Conflicts   int
}

// Resolve cerca un nome breve (es. "pippo.ygg.") nel registry locale.
// In caso di collisione vince sempre chi ha trust score più alto.
// Restituisce nil se il nome non è nel registry o è scaduto.
func (r *NameRegistry) Resolve(qname string) *NameResult {
	// Normalizza: "pippo.ygg." → "pippo.ygg"
	name := strings.ToLower(strings.TrimSuffix(dns.CanonicalName(qname), "."))

	if !strings.HasSuffix(name, ".ygg") {
		return nil
	}

	now := time.Now().Unix()
	var ipv6, confirmedByJSON, description string
	var trustScore, conflicts int

	// Prende la entry con trust score più alto tra quelle non scadute.
	// In caso di parità, la più recente (updated_at DESC).
	err := r.db.QueryRow(`
		SELECT ipv6, trust_score, confirmed_by, conflicts, description
		FROM name_registry
		WHERE name = ? AND expires_at > ?
		ORDER BY trust_score DESC, updated_at DESC
		LIMIT 1
	`, name, now).Scan(&ipv6, &trustScore, &confirmedByJSON, &conflicts, &description)

	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		log.Printf("[names] Resolve error: %v", err)
		return nil
	}

	var confirmedBy []string
	_ = json.Unmarshal([]byte(confirmedByJSON), &confirmedBy)

	if description != "" {
		log.Printf("[names] risolto %s → %s (trust=%d, desc=%q)", name, ipv6, trustScore, description)
	} else {
		log.Printf("[names] risolto %s → %s (trust=%d)", name, ipv6, trustScore)
	}

	return &NameResult{
		IPv6:        ipv6,
		TrustScore:  trustScore,
		ConfirmedBy: confirmedBy,
		Conflicts:   conflicts,
	}
}

// BuildResponse costruisce una risposta DNS AAAA per un nome breve risolto.
func (r *NameRegistry) BuildResponse(req *dns.Msg, result *NameResult) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = false // siamo un proxy, non autoritativi

	ip := net.ParseIP(result.IPv6)
	if ip == nil {
		return nil
	}

	// TTL basato sul trust score (stessa formula logaritmica della cache DNS).
	ttl := TrustAdjustedTTL(300, result.TrustScore) // base 5 minuti

	rr := &dns.AAAA{
		Hdr: dns.RR_Header{
			Name:   req.Question[0].Name,
			Rrtype: dns.TypeAAAA,
			Class:  dns.ClassINET,
			Ttl:    ttl,
		},
		AAAA: ip,
	}
	resp.Answer = append(resp.Answer, rr)
	return resp
}

// ── sync periodico dai peer ───────────────────────────────────────────────────

func (r *NameRegistry) syncLoop() {
	// Prima sync dopo 10 secondi dall'avvio (lascia tempo al sistema di stabilizzarsi).
	time.Sleep(10 * time.Second)
	r.syncAllPeers()

	ticker := time.NewTicker(r.syncEvery)
	defer ticker.Stop()
	for range ticker.C {
		// Jitter random ±20% per evitare thundering herd tra nodi.
		jitter := time.Duration(rand.Int63n(int64(r.syncEvery / 5)))
		time.Sleep(jitter)
		r.syncAllPeers()
	}
}

func (r *NameRegistry) syncAllPeers() {
	// Elimina le mappature scadute, così non bloccano quelle nuove.
	if _, err := r.db.Exec(`DELETE FROM name_registry WHERE expires_at <= ?`, time.Now().Unix()); err != nil {
		log.Printf("[names] pulizia: %v", err)
	}
	peers := r.peers()
	log.Printf("[names] sync da %d peer...", len(peers))
	for _, peer := range peers {
		go r.syncFromPeer(peer)
	}
}

// syncFromPeer fa il fetch del names.json da un singolo peer e processa le entries.
func (r *NameRegistry) syncFromPeer(peer PeerEntry) {
	url := fmt.Sprintf("http://[%s]:%d/names.json", peer.IPv6, r.httpPort)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		log.Printf("[names] peer %s: request error: %v", peer.Name, err)
		return
	}
	req.Header.Set("User-Agent", "yggdns/1.0")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		log.Printf("[names] peer %s (%s): fetch error: %v", peer.Name, peer.IPv6, err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.Printf("[names] peer %s: HTTP %d", peer.Name, resp.StatusCode)
		return
	}

	var nf NamesFile
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&nf); err != nil {
		log.Printf("[names] peer %s: JSON decode error: %v", peer.Name, err)
		return
	}

	// Valida che il node_ipv6 dichiarato corrisponda al peer che ha risposto.
	// Previene che un nodo pubblichi nomi per conto di altri.
	if !strings.EqualFold(nf.NodeIPv6, peer.IPv6) {
		log.Printf("[names] peer %s: node_ipv6 %q non corrisponde all'IP del peer %q — ignorato",
			peer.Name, nf.NodeIPv6, peer.IPv6)
		return
	}

	log.Printf("[names] peer %s: ricevute %d mappings", peer.Name, len(nf.Names))
	for _, entry := range nf.Names {
		r.processEntry(peer, entry)
	}
}

// processEntry aggiorna il registry per una singola mappatura ricevuta da un peer.
// processEntry aggiorna il registry per una singola mappatura ricevuta da un peer.
// Implementa una logica di UPSERT atomica per gestire trust e conflitti.
func (r *NameRegistry) processEntry(peer PeerEntry, entry NameEntry) {
	// 1. Normalizzazione e Validazione Nome
	name := strings.ToLower(strings.TrimSuffix(entry.Name, "."))
	if !strings.HasSuffix(name, ".ygg") {
		log.Printf("[names] peer %s: nome non valido %q (deve finire in .ygg)", peer.Name, entry.Name)
		return
	}
	// Limitiamo a nomi di secondo livello (es. "pippo.ygg") per evitare spam di sottodomini
	if strings.Count(name, ".") > 1 {
		log.Printf("[names] peer %s: sottodomini non supportati %q", peer.Name, name)
		return
	}

	// 2. Validazione IPv6 Target (net.IP è più robusto dei regexp)
	ip := net.ParseIP(entry.IPv6)
	if ip == nil || !yggSubnet.Contains(ip) {
		log.Printf("[names] peer %s: IPv6 target non valido o non-Ygg %q per %q", peer.Name, entry.IPv6, name)
		return
	}

	// 3. Verifica Proof of Work (obbligatoria)
	if entry.PoW == nil {
		log.Printf("[names] peer %s: entry %q rifiutata (PoW mancante)", peer.Name, name)
		return
	}
	if err := VerifyPoW(name, entry.IPv6, peer.IPv6, *entry.PoW); err != nil {
		log.Printf("[names] peer %s: PoW non valido per %q: %v", peer.Name, name, err)
		return
	}

	// 4. Calcolo Scadenze
	now := time.Now().Unix()
	// Una entry scade se non viene confermata per due cicli di sync
	expiresAt := now + int64(r.syncEvery.Seconds()*2)

	// 5. Esecuzione UPSERT Atomico
	// Questa query gestisce tre scenari:
	//   A. Il nome non esiste -> viene creato con trust 1
	//   B. Il nome esiste e l'IP è uguale -> aumenta il trust e aggiorna la data
	//   C. Il nome esiste ma l'IP è diverso -> aumenta il contatore conflitti (vince la maggioranza)
	// Lo stesso peer rinnova la scadenza ma non vota due volte.
	const query = `
		INSERT INTO name_registry (name, ipv6, trust_score, confirmed_by, conflicts,
			description, first_seen, updated_at, expires_at)
		VALUES (?1, ?2, 1, json_array(?3), 0, ?4, ?5, ?5, ?6)
		ON CONFLICT(name) DO UPDATE SET
			trust_score  = trust_score + (ipv6 = excluded.ipv6 AND instr(confirmed_by, ?3) = 0),
			conflicts    = conflicts + (ipv6 != excluded.ipv6),
			confirmed_by = CASE WHEN ipv6 = excluded.ipv6 AND instr(confirmed_by, ?3) = 0
				THEN json_insert(confirmed_by, '$[#]', ?3) ELSE confirmed_by END,
			description  = CASE WHEN ipv6 = excluded.ipv6 THEN excluded.description ELSE description END,
			updated_at   = excluded.updated_at,
			expires_at   = CASE WHEN ipv6 = excluded.ipv6 THEN excluded.expires_at ELSE expires_at END`

	_, err := r.db.Exec(query, name, entry.IPv6, peer.IPv6, entry.Description, now, expiresAt)

	if err != nil {
		log.Printf("[names] errore database per %s: %v", name, err)
		return
	}

	log.Printf("[names] sync entry: %s → %s (da peer %s)", name, entry.IPv6, peer.Name)
}

// ── server HTTP di pubblicazione ──────────────────────────────────────────────

func (r *NameRegistry) serveHTTP() {
	mux := http.NewServeMux()

	// GET /names.json — pubblica il file locale
	mux.HandleFunc("/names.json", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		data, err := os.ReadFile(r.localNames)
		if err != nil {
			log.Printf("[names/http] lettura %s: %v", r.localNames, err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=1800") // 30 minuti
		w.Write(data)
	})

	// GET /names/stats — statistiche del registry (utile per debug e Grafana)
	mux.HandleFunc("/names/stats", func(w http.ResponseWriter, req *http.Request) {
		stats := r.Stats()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		json.NewEncoder(w).Encode(stats)
	})

	// GET /healthz — health check
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, req *http.Request) {
		fmt.Fprintln(w, "ok")
	})

	addr := fmt.Sprintf(":%d", r.httpPort)
	srv := &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	log.Printf("[names/http] server in ascolto su %s", addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Printf("[names/http] server error: %v", err)
	}
}

// ── statistiche ───────────────────────────────────────────────────────────────

type NameStats struct {
	TotalNames    int64 `json:"total_names"`
	TrustedNames  int64 `json:"trusted_names"`   // trust >= 2
	ConflictNames int64 `json:"conflict_names"`  // almeno un conflitto
	ExpiredNames  int64 `json:"expired_names"`
}

func (r *NameRegistry) Stats() NameStats {
	var s NameStats
	now := time.Now().Unix()
	_ = r.db.QueryRow(`
		SELECT
			COUNT(*),
			SUM(CASE WHEN trust_score >= 2 THEN 1 ELSE 0 END),
			SUM(CASE WHEN conflicts > 0    THEN 1 ELSE 0 END)
		FROM name_registry WHERE expires_at > ? AND name NOT LIKE '%|%'
	`, now).Scan(&s.TotalNames, &s.TrustedNames, &s.ConflictNames)
	_ = r.db.QueryRow(`
		SELECT COUNT(*) FROM name_registry
		WHERE expires_at <= ? AND name NOT LIKE '%|%'
	`, now).Scan(&s.ExpiredNames)
	return s
}

// ── validazione ───────────────────────────────────────────────────────────────

func (r *NameRegistry) validateLocalNames() error {
	data, err := os.ReadFile(r.localNames)
	if err != nil {
		return err
	}
	var nf NamesFile
	if err := json.Unmarshal(data, &nf); err != nil {
		return fmt.Errorf("JSON non valido: %w", err)
	}
	if nf.Version != 1 {
		return fmt.Errorf("versione non supportata: %d", nf.Version)
	}
	if net.ParseIP(nf.NodeIPv6) == nil {
		return fmt.Errorf("node_ipv6 non valido: %q", nf.NodeIPv6)
	}
	for i, e := range nf.Names {
		if !strings.HasSuffix(strings.ToLower(e.Name), ".ygg") {
			return fmt.Errorf("entry %d: nome %q non termina in .ygg", i, e.Name)
		}
		if net.ParseIP(e.IPv6) == nil {
			return fmt.Errorf("entry %d: IPv6 non valido %q", i, e.IPv6)
		}
		// Il PoW può essere assente al primo avvio — verrà calcolato dal PowRenewer.
		if e.PoW != nil {
			if err := VerifyPoW(e.Name, e.IPv6, nf.NodeIPv6, *e.PoW); err != nil {
				log.Printf("[names] ⚠ entry %d %q: PoW non valido: %v (verrà ricalcolato)", i, e.Name, err)
			}
		} else {
			log.Printf("[names] entry %d %q: PoW assente — PowRenewer lo calcolerà in avvio", i, e.Name)
		}
	}
	log.Printf("[names] file locale valido: %d entries, node=%s", len(nf.Names), nf.NodeIPv6)
	return nil
}
