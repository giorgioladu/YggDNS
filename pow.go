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
// pow.go — Proof of Work Hashcash-style su SHA256 per yggdns
//
// Schema: SHA256(name + "|" + ipv6 + "|" + node_ipv6 + "|" + computed_at_unix + "|" + nonce)
//         il risultato deve avere i primi `difficulty` bit a zero.
//
// Difficoltà fissa: 28 bit → ~268,4M tentativi medi.
//   Su GX-415GA (4 core, 1.5GHz, AES-NI ma no SHA-NI):
//   ~2s con 4 goroutine parallele.
//
// Scadenza: 90 giorni da computed_at.
//   All'91° giorno i peer trovano il PoW scaduto durante il sync,
//   non votano/rinnovano il trust → il nome decade naturalmente.
//   Nessuna logica di invalidazione extra necessaria.
//
// Rinnovo: il demone controlla ogni ora se qualche entry si avvicina
//   alla scadenza (< 1 giorno rimanente) e rimina automaticamente.

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/bits"
	"os"
	"runtime"
	"sync"
	"context"
	"time"
)

// ── costanti ──────────────────────────────────────────────────────────────────

const (
	PowDifficulty  = 28              // bit a zero richiesti
	PowValidity    = 90 * 24 * time.Hour // durata massima del PoW
	PowRenewBefore = 28 * time.Hour  // rimina se scade entro questo tempo
)

// ── struttura PoW (embeddata in NameEntry) ────────────────────────────────────

// NamePoW contiene la prova di lavoro associata a una singola entry nome.
type NamePoW struct {
	Nonce      string `json:"nonce"`        // hex del nonce trovato (uint64)
	Difficulty int    `json:"difficulty"`   // deve essere >= PowDifficulty per essere accettato
	Hash       string `json:"hash"`         // hex del SHA256 risultante (per verifica rapida)
	ComputedAt string `json:"computed_at"`  // RFC3339 — usato per calcolare la scadenza
}

// ── input del PoW ─────────────────────────────────────────────────────────────

// powInput costruisce la stringa canonica su cui viene calcolato l'hash.
// Tutti i campi sono normalizzati in lowercase per evitare ambiguità.
// Il timestamp è unix seconds (non RFC3339) per semplicità e riproducibilità.
func powInput(name, ipv6, nodeIPv6 string, computedAt time.Time) []byte {
	ts := fmt.Sprintf("%d", computedAt.Unix())
	s := fmt.Sprintf("%s|%s|%s|%s",
		normalizeName(name),
		normalizeIPv6(ipv6),
		normalizeIPv6(nodeIPv6),
		ts,
	)
	return []byte(s)
}

// ── verifica ──────────────────────────────────────────────────────────────────

// VerifyPoW verifica che il PoW di una NameEntry sia valido e non scaduto.
// Restituisce un errore descrittivo se non valido.
func VerifyPoW(name, ipv6, nodeIPv6 string, pow NamePoW) error {
	// 1. Difficoltà sufficiente?
	if pow.Difficulty < PowDifficulty {
		return fmt.Errorf("difficoltà %d insufficiente (minimo %d)", pow.Difficulty, PowDifficulty)
	}

	// 2. Scadenza?
	computedAt, err := time.Parse(time.RFC3339, pow.ComputedAt)
	if err != nil {
		return fmt.Errorf("computed_at non valido: %w", err)
	}
	age := time.Since(computedAt)
	if age > PowValidity {
		return fmt.Errorf("PoW scaduto (età=%s, max=%s)", age.Round(time.Hour), PowValidity)
	}
	if computedAt.After(time.Now().Add(5 * time.Minute)) {
		// Tolleriamo 5 minuti di skew di clock tra nodi.
		return fmt.Errorf("computed_at nel futuro (%s)", computedAt.Format(time.RFC3339))
	}

	// 3. Nonce valido?
	nonceBytes, err := hex.DecodeString(pow.Nonce)
	if err != nil || len(nonceBytes) != 8 {
		return fmt.Errorf("nonce non valido: %q", pow.Nonce)
	}
	nonce := binary.BigEndian.Uint64(nonceBytes)

	// 4. Hash corretto?
	base := powInput(name, ipv6, nodeIPv6, computedAt)
	hash := computeHash(base, nonce)
	if !hasLeadingZeroBits(hash, PowDifficulty) {
		return fmt.Errorf("hash non soddisfa la difficoltà %d", PowDifficulty)
	}

	// 5. Hash dichiarato coerente?
	declaredHash := hex.EncodeToString(hash[:])
	if declaredHash != pow.Hash {
		return fmt.Errorf("hash dichiarato %q non corrisponde al calcolato %q",
			pow.Hash, declaredHash)
	}

	return nil
}

// IsExpiringSoon restituisce true se il PoW scade entro PowRenewBefore.
func IsExpiringSoon(pow NamePoW) bool {
	computedAt, err := time.Parse(time.RFC3339, pow.ComputedAt)
	if err != nil {
		return true // se non parsabile, trattalo come scaduto
	}
	remaining := time.Until(computedAt.Add(PowValidity))
	return remaining < PowRenewBefore
}

// ── mining ────────────────────────────────────────────────────────────────────

// MinePoW calcola un PoW valido per la tripla (name, ipv6, nodeIPv6).
// Usa tutti i core disponibili (runtime.NumCPU) in parallelo.
// Blocca fino al completamento — chiamare in una goroutine se serve non-blocking.
func MinePoW(ctx context.Context, name, ipv6, nodeIPv6 string) (NamePoW, error) {
	computedAt := time.Now().UTC().Truncate(time.Second)
	// Prepariamo il prefisso del payload per evitare di ricostruirlo ogni volta
	base := powInput(name, ipv6, nodeIPv6, computedAt)

	numWorkers := runtime.NumCPU()
	start := time.Now()
	
	// Canali per gestire il risultato e la terminazione
	type result struct {
		nonce uint64
		hash  [32]byte
	}
	found := make(chan result, 1)
	
	// Utilizziamo un context con cancellazione per fermare tutti i worker
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func(startNonce uint64) {
			defer wg.Done()
			
			// Riutilizziamo lo hasher per ogni worker per minimizzare le allocazioni
			hasher := sha256.New()
			nonce := startNonce
			
			// Buffer per il nonce per evitare conversioni pesanti nel loop
			nonceBuf := make([]byte, 8)
			
			for {
				select {
				case <-ctx.Done():
					return
				default:
					hasher.Reset()
					hasher.Write(base)
					binary.BigEndian.PutUint64(nonceBuf, nonce)
					hasher.Write(nonceBuf)
					
					var h [32]byte
					hasher.Sum(h[:0])

					if hasLeadingZeroBits(h, PowDifficulty) {
						select {
						case found <- result{nonce, h}:
							cancel() // Ferma gli altri worker immediatamente
						default:
						}
						return
					}
					nonce += uint64(numWorkers)
				}
			}
		}(uint64(w))
	}

	// Aspettiamo il risultato o la cancellazione del context esterno
	select {
	case res := <-found:
		elapsed := time.Since(start)
		hashHex := hex.EncodeToString(res.hash[:])
		nonceHex := fmt.Sprintf("%016x", res.nonce)

		log.Printf("[pow] trovato! nonce=%s tempo=%s", nonceHex, elapsed.Round(time.Millisecond))

		return NamePoW{
			Nonce:      nonceHex,
			Difficulty: PowDifficulty,
			Hash:       hashHex,
			ComputedAt: computedAt.Format(time.RFC3339),
		}, nil
		
	case <-ctx.Done():
		return NamePoW{}, ctx.Err()
	}
}

// ── helpers interni ───────────────────────────────────────────────────────────

// computeHash calcola SHA256(base || nonce_big_endian).
// Il nonce viene appeso come 8 byte big-endian per massimizzare la velocità
// (niente allocazioni stringa nel hot path).
func computeHash(base []byte, nonce uint64) [32]byte {
	buf := make([]byte, len(base)+8)
	copy(buf, base)
	binary.BigEndian.PutUint64(buf[len(base):], nonce)
	return sha256.Sum256(buf)
}

// hasLeadingZeroBits controlla che i primi `n` bit dell'hash siano zero.
func hasLeadingZeroBits(hash [32]byte, n int) bool {
	fullBytes := n / 8
	remainder := n % 8
	for i := 0; i < fullBytes; i++ {
		if hash[i] != 0 {
			return false
		}
	}
	if remainder > 0 {
		mask := byte(0xFF << (8 - remainder))
		if hash[fullBytes]&mask != 0 {
			return false
		}
	}
	return true
}

// LeadingZeroBits conta i leading zero bit di un hash (utile per il log).
func LeadingZeroBits(hash [32]byte) int {
	for i, b := range hash {
		if b != 0 {
			return i*8 + bits.LeadingZeros8(b)
		}
	}
	return 256
}

func normalizeName(s string) string {
	// lowercase, rimuovi trailing dot
	result := ""
	for _, c := range s {
		if c >= 'A' && c <= 'Z' {
			result += string(c + 32)
		} else if c != '.' || len(result) < len(s)-1 {
			result += string(c)
		}
	}
	return result
}

func normalizeIPv6(s string) string {
	result := ""
	for _, c := range s {
		if c >= 'A' && c <= 'F' {
			result += string(c + 32)
		} else {
			result += string(c)
		}
	}
	return result
}

// ── rinnovo automatico ────────────────────────────────────────────────────────

// PowRenewer controlla periodicamente il file names.json locale e rimina
// le entry il cui PoW scade entro PowRenewBefore (default 24h).
// Gira come goroutine in background — non blocca mai il proxy DNS.
type PowRenewer struct {
	namesFile string
}

func NewPowRenewer(namesFile string) *PowRenewer {
	return &PowRenewer{namesFile: namesFile}
}

// Start avvia il loop di rinnovo. Controlla ogni ora.
func (r *PowRenewer) Start() {
	go r.loop()
}

func (r *PowRenewer) loop() {
	// Prima verifica dopo 1 minuto dall'avvio.
	time.Sleep(1 * time.Minute)
	r.checkAndRenew()

	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for range ticker.C {
		r.checkAndRenew()
	}
}

func (r *PowRenewer) checkAndRenew() {
	data, err := os.ReadFile(r.namesFile)
	if err != nil {
		log.Printf("[pow/renew] lettura %s: %v", r.namesFile, err)
		return
	}

	var nf NamesFile
	if err := json.Unmarshal(data, &nf); err != nil {
		log.Printf("[pow/renew] parse %s: %v", r.namesFile, err)
		return
	}

	changed := false
	for i := range nf.Names {
		entry := &nf.Names[i]
		if entry.PoW == nil || IsExpiringSoon(*entry.PoW) {
			log.Printf("[pow/renew] rinnovo PoW per %q (scadenza imminente o assente)", entry.Name)
			pow, err := MinePoW(context.Background(),entry.Name, entry.IPv6, nf.NodeIPv6)
			if err != nil {
				log.Printf("[pow/renew] mining fallito per %q: %v", entry.Name, err)
				continue
			}
			entry.PoW = &pow
			changed = true
		}
	}

	if !changed {
		return
	}

	// Aggiorna published_at e riscrive il file.
	nf.PublishedAt = time.Now().UTC()
	out, err := json.MarshalIndent(nf, "", "  ")
	if err != nil {
		log.Printf("[pow/renew] marshal: %v", err)
		return
	}
	if err := os.WriteFile(r.namesFile, out, 0644); err != nil {
		log.Printf("[pow/renew] scrittura %s: %v", r.namesFile, err)
		return
	}
	log.Printf("[pow/renew] %s aggiornato con PoW rinnovati", r.namesFile)
}
