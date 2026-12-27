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
// consensus.go — Fan-out DNS verso peer yggdns con sistema di trust distribuito
//
// Flusso:
//   1. Interroga tutti i peer abilitati in parallelo (goroutine fan-out)
//   2. Ignora NXDOMAIN e timeout (peer obsoleti o malevoli)
//   3. Raggruppa le risposte per answer_hash (SHA256 del wire normalizzato)
//   4. Il gruppo con più voti vince; se >= min_consensus → trusted
//   5. Discordanze tra gruppi → log anomalia
//   6. TTL effettivo = base_ttl × log2(trust_score + 1)
//
// PERSISTENZA PEER:
//   - I peer che rispondono correttamente vengono tracciati
//   - Periodicamente salvati in peers.json per il riavvio successivo
//   - Al boot, i peer precedenti vengono caricati immediatamente

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
	
    "net/http"
    
	"github.com/miekg/dns"
)

// ── configurazione peer ───────────────────────────────────────────────────────

// PeerConfig è la struttura del file peers.json.
type PeerConfig struct {
	MinConsensus int          `json:"min_consensus"`
	Peers        []PeerEntry  `json:"peers"`
}

// Modifica la struttura per supportare il dinamismo
type ConsensusEngine struct {
	mu           sync.RWMutex
	peers        []PeerEntry // Campo spostato qui per accesso diretto
	minConsensus int
	timeout      time.Duration
	peersFile    string // Path al file peers.json per la persistenza
	responsivePeers map[string]time.Time // Traccia peer che hanno risposto (IPv6:Port → timestamp)
	peersMutex   sync.Mutex // Lock separato per responsivePeers
}

// PeerEntry descrive un singolo peer yggdns.
type PeerEntry struct {
	Name    string `json:"name"`
	IPv6    string `json:"ipv6"`
	Port    int    `json:"port"`
	Enabled bool   `json:"enabled"`
}

// LoadPeerConfig legge e valida il file JSON dei peer.
func LoadPeerConfig(path string) (*PeerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("peers: lettura file: %w", err)
	}
	var cfg PeerConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("peers: parsing JSON: %w", err)
	}
	if cfg.MinConsensus < 1 {
		cfg.MinConsensus = 2 // default sicuro
	}
	// Valida gli indirizzi IPv6
	active := cfg.Peers[:0]
	for _, p := range cfg.Peers {
		if !p.Enabled {
			continue
		}
		if net.ParseIP(p.IPv6) == nil {
			log.Printf("[peers] IPv6 non valido per peer %q (%s) — ignorato", p.Name, p.IPv6)
			continue
		}
		if p.Port == 0 {
			p.Port = 53
		}
		active = append(active, p)
	}
	cfg.Peers = active
	log.Printf("[peers] caricati %d peer attivi da %s (min_consensus=%d)",
		len(cfg.Peers), path, cfg.MinConsensus)
	return &cfg, nil
}

// ── risultato da un singolo peer ──────────────────────────────────────────────

type peerResponse struct {
	peer   PeerEntry
	msg    *dns.Msg
	hash   string // SHA256 del wire normalizzato (senza ID e TTL)
	err    error
}

// ── motore di consenso ────────────────────────────────────────────────────────
func NewConsensusEngine(minConsensus int, timeout time.Duration) *ConsensusEngine {
	return &ConsensusEngine{
		peers:           []PeerEntry{},
		minConsensus:    minConsensus,
		timeout:         timeout,
		responsivePeers: make(map[string]time.Time),
	}
}

// SetPeersFile imposta il path al file peers.json per la persistenza
func (e *ConsensusEngine) SetPeersFile(path string) {
	e.peersFile = path
}

// ConsensusResult è il risultato della risoluzione con consenso.
type ConsensusResult struct {
	Msg         *dns.Msg  // risposta a maggioranza (nil se nessun consenso)
	TrustScore  int       // numero di peer che hanno confermato
	ConfirmedBy []string  // IPv6 dei peer concordi
	HasConflict bool      // true se c'erano risposte discordanti
	Trusted     bool      // true se TrustScore >= MinConsensus
}

// Resolve interroga tutti i peer e calcola il consenso.
func (e *ConsensusEngine) Resolve(req *dns.Msg) *ConsensusResult {
	e.mu.RLock()
	// Copiamo la slice per evitare race conditions durante l'iterazione
	currentPeers := make([]PeerEntry, len(e.peers))
	copy(currentPeers, e.peers)
	e.mu.RUnlock()

	if len(currentPeers) == 0 {
		return nil
	}
    
	responses := e.fanOut(req, currentPeers)

	// Filtra: ignoriamo NXDOMAIN, errori e timeout.
	// Ragione: un peer senza quella zona configurata o un attaccante
	// che vuole abbassare il trust risponderebbero NXDOMAIN.
	var valid []peerResponse
	for _, r := range responses {
		if r.err != nil {
			log.Printf("[consensus] peer %s (%s): %v", r.peer.Name, r.peer.IPv6, r.err)
			continue
		}
		if r.msg.Rcode == dns.RcodeNameError {
			log.Printf("[consensus] peer %s (%s): NXDOMAIN — ignorato", r.peer.Name, r.peer.IPv6)
			continue
		}
		if r.msg.Rcode != dns.RcodeSuccess {
			log.Printf("[consensus] peer %s (%s): rcode=%d — ignorato", r.peer.Name, r.peer.IPv6, r.msg.Rcode)
			continue
		}
		valid = append(valid, r)
		
		// ✓ TRACCIA peer responsivo
		e.trackResponsivePeer(r.peer)
	}

	if len(valid) == 0 {
		return &ConsensusResult{}
	}

	// Raggruppa per hash della risposta.
	groups := make(map[string][]peerResponse)
	for _, r := range valid {
		groups[r.hash] = append(groups[r.hash], r)
	}

	// Trova il gruppo con più voti.
	var winner []peerResponse
	for _, group := range groups {
		if len(group) > len(winner) {
			winner = group
		}
	}

	// Rileva discordanze tra gruppi.
	hasConflict := len(groups) > 1
	if hasConflict {
		logConflict(req, groups)
	}

	confirmedBy := make([]string, 0, len(winner))
	for _, r := range winner {
		confirmedBy = append(confirmedBy, r.peer.IPv6)
	}

	trusted := len(winner) >= e.minConsensus

	return &ConsensusResult{
		Msg:         winner[0].msg,
		TrustScore:  len(winner),
		ConfirmedBy: confirmedBy,
		HasConflict: hasConflict,
		Trusted:     trusted,
	}
}

// Peers restituisce una copia della lista corrente (statici + scoperti).
func (e *ConsensusEngine) Peers() []PeerEntry {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return append([]PeerEntry(nil), e.peers...)
}

// fanOut invia la query a tutti i peer in parallelo e raccoglie le risposte.
func (e *ConsensusEngine) fanOut(req *dns.Msg, peers []PeerEntry) []peerResponse {
	var mu sync.Mutex
	var wg sync.WaitGroup
	results := make([]peerResponse, 0, len(peers))

	for _, peer := range peers {
		wg.Add(1)
		go func(p PeerEntry) {
			defer wg.Done()
			r := e.queryPeer(req, p)
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		}(peer)
	}
	wg.Wait()
	return results
}

// queryPeer invia una singola query DNS a un peer e ne calcola l'hash.
func (e *ConsensusEngine) queryPeer(req *dns.Msg, peer PeerEntry) peerResponse {
	client := &dns.Client{
		Net:     "udp",
		Timeout: e.timeout,
	}

	// Copia il messaggio con un ID fresco per ogni peer.
	query := req.Copy()
	query.Id = dns.Id()

	target := fmt.Sprintf("[%s]:%d", peer.IPv6, peer.Port)
	resp, _, err := client.Exchange(query, target)
	if err != nil {
		return peerResponse{peer: peer, err: err}
	}

	return peerResponse{
		peer: peer,
		msg:  resp,
		hash: hashResponse(resp),
	}
}

// trackResponsivePeer registra un peer che ha risposto correttamente
func (e *ConsensusEngine) trackResponsivePeer(peer PeerEntry) {
	key := net.JoinHostPort(peer.IPv6, strconv.Itoa(peer.Port))
	e.peersMutex.Lock()
	e.responsivePeers[key] = time.Now()
	e.peersMutex.Unlock()
}

/// UpdatePeers integra peer statici + dinamici
func (e *ConsensusEngine) UpdatePeers(newPeers []PeerEntry) {
	e.mu.Lock()
	defer e.mu.Unlock()

	peerMap := make(map[string]PeerEntry)

	// Mantieni peer esistenti
	for _, p := range e.peers {

		key := net.JoinHostPort(p.IPv6, strconv.Itoa(p.Port))

		peerMap[key] = p
	}

	// Merge nuovi peer
	for _, p := range newPeers {

		// sanity check
		if p.IPv6 == "" || p.Port == 0 {
			continue
		}

		key := net.JoinHostPort(p.IPv6, strconv.Itoa(p.Port))

		// preserva Enabled se già presente
		if existing, ok := peerMap[key]; ok {

			// se il peer esistente è enabled
			// non sovrascriverlo con uno "vuoto"
			if existing.Enabled {
				p.Enabled = true
			}
		}

		if _, exists := peerMap[key]; !exists {

			log.Printf(
				"[discovery] nuovo peer: %s",
				key,
			)
		}

		peerMap[key] = p
	}

	// rebuild slice
	merged := make([]PeerEntry, 0, len(peerMap))

	for _, p := range peerMap {
		merged = append(merged, p)
	}

	e.peers = merged

	log.Printf(
		"[discovery] peer totali: %d",
		len(e.peers),
	)
}


func (e *ConsensusEngine) StartDiscovery(apiAddr string, interval time.Duration) {
    ticker := time.NewTicker(interval)
    // Eseguiamo un primo fetch immediato
    e.refreshPeers(apiAddr)

    // Avvia persistence periodica dei peer responsivi
    go e.StartPersistenceTicker(30 * time.Second)

    go func() {
        for range ticker.C {
            e.refreshPeers(apiAddr)
        }
    }()
}

func (e *ConsensusEngine) refreshPeers(socketPath string) {
	// 1. Auto-rilevamento del socket se il path è quello di default o vuoto
	if socketPath == "" || socketPath == "localhost:9001" {
		standardPaths := []string{
			"/var/run/yggdrasil/yggdrasil.sock", // Path comune su Fedora/RedHat
			"/var/run/yggdrasil.sock",           // Path alternativo
		}
		for _, p := range standardPaths {
			if _, err := os.Stat(p); err == nil {
				socketPath = p
				break
			}
		}
	}

	// 2. Connessione al socket Unix
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		log.Printf("[discovery] Errore connessione socket Yggdrasil: %v", err)
		return
	}
	defer conn.Close()

	// 3. Invio richiesta in formato JSON (Protocollo Admin API v0.5)
	// Usiamo l'encoder per assicurarci che il formato sia perfetto
	request := map[string]string{"request": "getPeers"}
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		log.Printf("[discovery] Errore invio richiesta al socket: %v", err)
		return
	}

	// 4. Lettura risposta con Decoder
	// Il decoder gestisce lo stream fino a completamento dell'oggetto JSON,
	// risolvendo il problema dell' "unexpected end of JSON input".
	var yggResp struct {
		Response struct {
			Peers []struct {
				Address string `json:"address"`
			} `json:"peers"`
		} `json:"response"`
	}

	if err := json.NewDecoder(conn).Decode(&yggResp); err != nil {
		log.Printf("[discovery] Errore parsing dati dal socket: %v", err)
		return
	}

	// 5. Filtraggio e aggiornamento della lista peer
	var newPeers []PeerEntry
	for _, p := range yggResp.Response.Peers {
		parsedIP := net.ParseIP(p.Address)
		// Verifichiamo che l'IP sia valido e appartenga alla subnet Yggdrasil
		if parsedIP != nil && yggSubnet.Contains(parsedIP) {
			newPeers = append(newPeers, PeerEntry{
				IPv6:    p.Address,
				Port:    53, // Assumiamo la porta DNS standard per i vicini
				Enabled: true,
			})
		}
	}

	// 6. Scrittura sicura nella struttura ConsensusEngine
	e.UpdatePeers(newPeers)

	log.Printf("[discovery] Peer aggiornati via Unix Socket: %d vicini diretti trovati", len(newPeers))
}

// ── Persistenza peer responsivi ───────────────────────────────────────────────

// StartPersistenceTicker avvia il salvataggio periodico dei peer responsivi
func (e *ConsensusEngine) StartPersistenceTicker(interval time.Duration) {
	if e.peersFile == "" {
		return // Se peersFile non è impostato, salta
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		if err := e.persistResponsivePeers(); err != nil {
			log.Printf("[persistence] Errore salvataggio peer responsivi: %v", err)
		}
	}
}

// persistResponsivePeers salva i peer che hanno risposto in peers.json
func (e *ConsensusEngine) persistResponsivePeers() error {
	if e.peersFile == "" {
		return nil
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	e.peersMutex.Lock()
	defer e.peersMutex.Unlock()

	// Se nessun peer responsivo, non scrivere
	if len(e.responsivePeers) == 0 {
		return nil
	}

	// Merge: mantieni i peer existing, aggiungi i responsivi
	peerMap := make(map[string]PeerEntry)

	// Carica peer esistenti (già in memoria)
	for _, p := range e.peers {
		key := net.JoinHostPort(p.IPv6, strconv.Itoa(p.Port))
		peerMap[key] = p
	}

	// Aggiungi/aggiorna i peer responsivi
	for keyStr := range e.responsivePeers {
		// Parsifica IPv6:Port
		ipv6, portStr, err := net.SplitHostPort(keyStr)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			continue
		}

		// Se già presente, aggiorna il timestamp ma mantieni la configurazione
		if existing, ok := peerMap[keyStr]; ok {
			existing.Enabled = true
			peerMap[keyStr] = existing
		} else {
			// Nuovo peer responsivo
			peerMap[keyStr] = PeerEntry{
				Name:    fmt.Sprintf("discovered-%s", ipv6[:8]),
				IPv6:    ipv6,
				Port:    port,
				Enabled: true,
			}
			log.Printf("[persistence] Nuovo peer responsivo scoperto: %s", keyStr)
		}
	}

	// Costruisci la PeerConfig da salvare
	cfg := &PeerConfig{
		MinConsensus: e.minConsensus,
		Peers:        make([]PeerEntry, 0, len(peerMap)),
	}

	for _, p := range peerMap {
		cfg.Peers = append(cfg.Peers, p)
	}

	// Serializza a JSON
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling: %w", err)
	}

	// Scrivi atomicamente (temp + rename)
	tmpFile := e.peersFile + ".tmp"
	if err := os.WriteFile(tmpFile, data, 0644); err != nil {
		return fmt.Errorf("write temp: %w", err)
	}

	if err := os.Rename(tmpFile, e.peersFile); err != nil {
		os.Remove(tmpFile)
		return fmt.Errorf("rename: %w", err)
	}

	log.Printf("[persistence] Salvati %d peer in %s", len(cfg.Peers), e.peersFile)
	return nil
}

// ── TTL con trust ─────────────────────────────────────────────────────────────

// TrustAdjustedTTL calcola il TTL effettivo moltiplicato per il trust.
// Scala logaritmica: trust=1→×1, trust=2→×1.58, trust=4→×2.32, trust=8→×3
// Così un singolo peer ha TTL base, il consenso pieno lo estende gradualmente.
func TrustAdjustedTTL(baseTTL uint32, trustScore int) uint32 {
	if trustScore <= 0 {
		return baseTTL
	}
	multiplier := math.Log2(float64(trustScore) + 1.0)
	adjusted := float64(baseTTL) * multiplier
	return uint32(math.Round(adjusted))
}

// ── helpers ───────────────────────────────────────────────────────────────────

// hashResponse calcola uno SHA256 della risposta DNS normalizzata.
// Azzerata l'ID (cambia per ogni query) e i TTL (variabili per cache age)
// così due risposte semanticamente identiche producono lo stesso hash.
func hashResponse(msg *dns.Msg) string {
	// Copia per non modificare l'originale.
	clone := msg.Copy()
	clone.Id = 0
	// Azzera i TTL per il confronto — due risposte con TTL diversi
	// ma stesso contenuto sono semanticamente equivalenti.
	for _, section := range [][]dns.RR{clone.Answer, clone.Ns, clone.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype != dns.TypeOPT {
				rr.Header().Ttl = 0
			}
		}
	}
	wire, err := clone.Pack()
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(wire)
	return fmt.Sprintf("%x", sum)
}

// logConflict scrive un log dettagliato quando i peer danno risposte discordanti.
func logConflict(req *dns.Msg, groups map[string][]peerResponse) {
	qname := ""
	if len(req.Question) > 0 {
		qname = req.Question[0].Name
	}
	log.Printf("[consensus] ⚠ ANOMALIA — risposte discordanti per %s (%d gruppi distinti):", qname, len(groups))
	for hash, group := range groups {
		peers := make([]string, 0, len(group))
		for _, r := range group {
			peers = append(peers, fmt.Sprintf("%s(%s)", r.peer.Name, r.peer.IPv6))
		}
		// Mostra il primo RR della risposta per capire cosa sta dicendo questo gruppo.
		sample := ""
		if len(group[0].msg.Answer) > 0 {
			sample = group[0].msg.Answer[0].String()
		}
		log.Printf("[consensus]   hash=%s... voti=%d peer=%v risposta=%q",
			hash[:12], len(group), peers, sample)
	}
}

// FetchYggdrasilPeers interroga l'API locale di Yggdrasil per trovare i vicini
func (e *ConsensusEngine) FetchYggdrasilPeers(apiAddr string) ([]PeerEntry, error) {
	// Esempio: chiamata all'API JSON-RPC di Yggdrasil
	// Nota: l'API di Yggdrasil solitamente richiede una richiesta POST con metodo "getPeers"
	client := &http.Client{Timeout: 5 * time.Second}
	
	resp, err := client.Get(fmt.Sprintf("http://%s/getPeers", apiAddr))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var yggResp struct {
		Response map[string]struct {
			IP string `json:"address"`
		} `json:"response"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&yggResp); err != nil {
		return nil, err
	}

	var discovered []PeerEntry
	for _, data := range yggResp.Response {
		discovered = append(discovered, PeerEntry{
			Name:    "auto-discovered",
			IPv6:    data.IP,
			Port:    53, // Assumiamo la porta DNS standard
			Enabled: true,
		})
	}
	return discovered, nil
}
