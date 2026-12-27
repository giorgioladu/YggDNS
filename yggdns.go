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
// yggdns.go — yggdns DNS-proxy for Yggdrasil network
// Port of https://github.com/ru-crypto-anarchy/yggNS (Python) to Go
//
// Moduli:
//   cache.go     — cache SQLite con TTL configurabile e trust score
//   consensus.go — fan-out verso peer yggdns con sistema di trust distribuito
//   names.go     — registry distribuito di nomi brevi .ygg
//   metrics.go   — metriche Prometheus su :9153/metrics

package main

import (
	"encoding/base32"
	"encoding/hex"
	"errors"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	VERSION = "1.03"
	AUTHOR  = "Enki"
	YEAR    = "2026"
)

// ── regexp per i tre formati di indirizzo Yggdrasil ──────────────────────────

var (
	reStraight = regexp.MustCompile(`(?i)^(02|03)[0-9a-f]{30}$`)
	reBase32   = regexp.MustCompile(`(?i)^[23][a-z2-7]{24}$`)
	reDashed   = regexp.MustCompile(`(?i)^0?[23][0-9a-f-]{0,37}$`)
)

var yggSubnet *net.IPNet

func init() {
	_, yggSubnet, _ = net.ParseCIDR("0200::/7")
}

type yggResult struct {
	ipv6   string
	format string // "STRAIGHT" | "BASE32" | "DASHED"
}

func catchYggIPv6(qname string) *yggResult {
	qname = strings.ToLower(strings.TrimSuffix(qname, "."))
	if !strings.HasSuffix(qname, ".ygg") {
		return nil
	}
	
	// Estraiamo l'ultima label (es. "0201..." in "pippo.0201....ygg")
	labels := dns.SplitDomainName(qname)
	if len(labels) < 2 { return nil }
	encoded := labels[len(labels)-2] // Prende la penultima label

	var ip net.IP
	var format string

	switch {
	case reStraight.MatchString(encoded):
		format = "STRAIGHT"
		bytes, _ := hex.DecodeString(encoded)
		ip = net.IP(bytes)
	case reBase32.MatchString(encoded):
		format = "BASE32"
		// Logica base32 corretta con padding e prefisso
		prefix := []byte{0x02} 
		if encoded[0] == '3' { prefix = []byte{0x03} }
		
		b32part := strings.ToUpper(encoded[1:])
		padding := (8 - len(b32part)%8) % 8
		decoded, err := base32.StdEncoding.DecodeString(b32part + strings.Repeat("=", padding))
		if err != nil { return nil }
		ip = append(prefix, decoded...)
	case reDashed.MatchString(encoded):
		format = "DASHED"
		ip = net.ParseIP(strings.ReplaceAll(encoded, "-", ":"))
	default:
		return nil
	}

	if ip == nil || !yggSubnet.Contains(ip) {
		return nil
	}
	return &yggResult{ipv6: ip.String(), format: format}
}

func hexToIPv6Colon(h string) string {
	groups := make([]string, 8)
	for i := 0; i < 8; i++ {
		groups[i] = h[i*4 : i*4+4]
	}
	return strings.Join(groups, ":")
}

// ── config ────────────────────────────────────────────────────────────────────

type config struct {
	listenAddr string
	listenPort int
	bypassNS   string
	timeout    time.Duration
	cache      *CacheDB
	consensus  *ConsensusEngine
	names      *NameRegistry
	metrics    *Metrics
	minTrust   int
}

// ── main ──────────────────────────────────────────────────────────────────────

func main() {
	listenAddr  := flag.String("a",            "::1",    "IPv6 address su cui ascoltare")
	listenPort  := flag.Int("p",               53,    "Porta UDP")
	bypassNS    := flag.String("b",            "8.8.8.8",       "Bypass DNS per query non-Ygg (es. 8.8.8.8)")
	timeout     := flag.Int("t",               5,        "Timeout query upstream (secondi)")
	logFile     := flag.String("log",          "",       "File di log (default: stderr)")
	cacheFile   := flag.String("cache",        "cache.db",       "Path database SQLite")
	maxTTL      := flag.Int("max-ttl",         3600,     "TTL massimo in cache (secondi); 0 = usa TTL risposta")
	minTTLsec   := flag.Int("min-ttl",         5,        "TTL minimo in cache (secondi); 0 = disabilitato")
	defaultTTL  := flag.Int("default-ttl",     120,       "TTL per risposte senza RR (NXDOMAIN vuoto)")
	peersFile   := flag.String("peers",        "",       "Path file JSON dei peer yggdns")
	minTrust    := flag.Int("min-trust",       2,        "Trust score minimo per servire dalla cache")
	namesFile   := flag.String("names",        "",       "Path del file names.json locale da pubblicare")
	publishPort := flag.Int("publish-port",    5555,     "Porta HTTP per pubblicare names.json e sync dai peer")
	metricsAddr := flag.String("metrics-addr", "127.0.0.1:9153",  "Indirizzo HTTP per /metrics; vuoto = disabilitate")
	showVersion := flag.Bool("v", false, "Mostra la versione ed esce")
	flag.Usage = printUsage
	flag.Parse()

	if *showVersion {
		fmt.Printf("yggdns v%s\n", VERSION)
		return
	}
	printBanner()

	// Logging
	if *logFile != "" {
		f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			log.Fatalf("Log file: %v", err)
		}
		defer f.Close()
		log.SetOutput(f)
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.Println("=== yggdns DNS-proxy avviato [v ",VERSION," , by ",AUTHOR," (c) ",YEAR,"] ===" )

	cfg := &config{
		listenAddr: *listenAddr,
		listenPort: *listenPort,
		bypassNS:   *bypassNS,
		timeout:    time.Duration(*timeout) * time.Second,
		minTrust:   *minTrust,
	}

	// Cache SQLite — richiesta da consensus e names
	if *cacheFile != "" {
		c, err := NewCacheDB(
			*cacheFile,
			time.Duration(*maxTTL)*time.Second,
			time.Duration(*minTTLsec)*time.Second,
			time.Duration(*defaultTTL)*time.Second,
		)
		if err != nil {
			log.Fatalf("Cache init: %v", err)
		}
		defer c.Close()
		cfg.cache = c
		log.Printf("[cache] SQLite attiva: %s (min-ttl=%ds, max-ttl=%ds, default-ttl=%ds)",
			*cacheFile, *minTTLsec, *maxTTL, *defaultTTL)
	}
	
	
		// Consensus engine
		var peerCfg *PeerConfig

		peerCfg = &PeerConfig{
			MinConsensus: 2,
			Peers:         []PeerEntry{},
		}

		// ─────────────────────────────────────────────
		// Caricamento peer statici
		// ─────────────────────────────────────────────
		if *peersFile != "" {

			data, err := os.ReadFile(*peersFile)
			if err != nil {
				log.Fatalf(
					"[consensus] errore lettura peers file: %v",
					err,
				)
			}

			if err := json.Unmarshal(data, peerCfg); err != nil {
				log.Fatalf(
					"[consensus] errore parsing peers file: %v",
					err,
				)
			}

			log.Printf(
				"[consensus] caricati %d peer statici",
				len(peerCfg.Peers),
			)
		}

		// ─────────────────────────────────────────────
		// Avvio consensus engine
		// ─────────────────────────────────────────────
		cfg.consensus = NewConsensusEngine(
			peerCfg.MinConsensus,
			cfg.timeout,
		)

		// ✓ NUOVO: Imposta il path al file peers.json per la persistenza
		if *peersFile != "" {
			cfg.consensus.SetPeersFile(*peersFile)
			log.Printf("[consensus] Persistenza peer abilitata su %s", *peersFile)
		}

		// Carica peer statici nel motore
		cfg.consensus.UpdatePeers(peerCfg.Peers)
		// Assumiamo che l'API Yggdrasil sia su localhost:9001 (default)
		go cfg.consensus.StartDiscovery("localhost:9001", 5*time.Minute)
		log.Println("[consensus] Auto-discovery avviata via API locale Yggdrasil")

		log.Printf(
			"[consensus] engine avviato con %d peer",
			len(peerCfg.Peers),
		)

	// Name registry — attivo se abbiamo un names.json locale O dei peer da interrogare
	if *namesFile != "" || peerCfg != nil {
		if cfg.cache == nil {
			log.Fatal("[names] richiede -cache per funzionare")
		}
		nr, err := NewNameRegistry(cfg.cache.db, *namesFile, cfg.consensus.Peers, *publishPort)
		if err != nil {
			log.Fatalf("NameRegistry init: %v", err)
		}
		cfg.names = nr
		log.Printf("[names] registry attivo (publish-port=%d, names-file=%q)",
			*publishPort, *namesFile)

		// Avvia il rinnovo automatico del PoW (controlla ogni ora,
		// rimina se scade entro 24h — mining parallelo su tutti i core).
		if *namesFile != "" {
			NewPowRenewer(*namesFile).Start()
			log.Println("[pow] renewer automatico avviato")
		}
	}

	// Metriche Prometheus
	if *metricsAddr != "" {
		cfg.metrics = NewMetrics(*metricsAddr)
		if cfg.cache != nil {
			go func() {
				for range time.Tick(30 * time.Second) {
					stats := cfg.cache.Stats(*minTrust)
					cfg.metrics.UpdateCacheEntries(stats.TotalEntries)
				}
			}()
		}
	}

	// Socket UDP
	addr := fmt.Sprintf("[%s]:%d", *listenAddr, *listenPort)
	pc, err := net.ListenPacket("udp6", addr)
	if err != nil {
		log.Fatalf("Listen: %v", err)
	}
	defer pc.Close()
	log.Printf("[dns] In ascolto su %s", addr)

	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := pc.ReadFrom(buf)
		if err != nil {
			log.Printf("[dns] ReadFrom: %v", err)
			continue
		}
		packet := make([]byte, n)
		copy(packet, buf[:n])
		go handleQuery(pc, clientAddr, packet, cfg)
	}
}

// ── handler ───────────────────────────────────────────────────────────────────

func handleQuery(pc net.PacketConn, clientAddr net.Addr, wire []byte, cfg *config) {
	start := time.Now()

	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err != nil {
		log.Printf("[query] Unpack: %v", err)
		return
	}
	if len(msg.Question) == 0 {
		return
	}

	q := msg.Question[0]
	qname := q.Name
	qtype := dns.TypeToString[q.Qtype]
	log.Printf("[query] %s %s", qname, qtype)

	// ── STEP 0: nomi pubblicati da questo nodo (names.json locale) ───────────
	if cfg.names != nil {
		if res := cfg.names.ResolveLocal(qname); res != nil {
			resp := new(dns.Msg)
			resp.SetReply(msg) // per tipi diversi da AAAA: NOERROR senza record
			if q.Qtype == dns.TypeAAAA {
				resp = cfg.names.BuildResponse(msg, res)
			}
			if resp != nil {
				log.Printf("[query] NOME LOCALE: %s → %s", qname, res.IPv6)
				sendResponse(pc, clientAddr, resp)
				return
			}
		}
	}

	// ── STEP 1: nome breve nel registry? ─────────────────────────────────────
	// Controlla prima del formato Ygg standard: "pippo.ygg" non ha un
	// indirizzo IPv6 codificato nel nome, ma può essere nel registry.
	if cfg.names != nil && q.Qtype == dns.TypeAAAA {
		if result := cfg.names.Resolve(qname); result != nil {
			if result.TrustScore >= cfg.minTrust {
				log.Printf("[query] NAME REGISTRY HIT: %s → %s (trust=%d)",
					qname, result.IPv6, result.TrustScore)
				resp := cfg.names.BuildResponse(msg, result)
				if resp != nil {
					sendResponse(pc, clientAddr, resp)
					if cfg.metrics != nil {
						cfg.metrics.RecordCacheHit("name", time.Since(start))
					}
					return
				}
			} else {
				log.Printf("[query] name registry: trust=%d < soglia=%d per %s — continuo",
					result.TrustScore, cfg.minTrust, qname)
			}
		}
	}

	// ── STEP 2: cache lookup DNS standard ────────────────────────────────────
	if cfg.cache != nil {
		if entry := cfg.cache.Get(msg); entry != nil {
			if entry.TrustScore >= cfg.minTrust {
				log.Printf("[query] CACHE HIT (trust=%d) %s", entry.TrustScore, qname)
				sendResponse(pc, clientAddr, entry.Msg)
				if cfg.metrics != nil {
					cfg.metrics.RecordCacheHit("ygg", time.Since(start))
				}
				return
			}
			log.Printf("[query] cache hit ma trust=%d < soglia=%d — risolvo di nuovo",
				entry.TrustScore, cfg.minTrust)
		}
		if cfg.metrics != nil {
			cfg.metrics.RecordCacheMiss()
		}
	}

	// ── STEP 3: risoluzione Yggdrasil ────────────────────────────────────────
	ygg := catchYggIPv6(qname)

	var (
		resp        *dns.Msg
		trustScore  int
		confirmedBy []string
		hasConflict bool
	)

	if ygg != nil {
		// 3a — Fan-out con consenso peer
		if cfg.consensus != nil {
			result := cfg.consensus.Resolve(msg)
			if result.Msg != nil {
				resp        = result.Msg
				trustScore  = result.TrustScore
				confirmedBy = result.ConfirmedBy
				hasConflict = result.HasConflict
				log.Printf("[query] consenso: trust=%d, conflitto=%v, %s",
					trustScore, hasConflict, qname)
				if !result.Trusted {
					log.Printf("[query] trust insufficiente (%d < %d) — rispondo senza cachare",
					
						trustScore, cfg.consensus.minConsensus)
				}
			} else {
				log.Printf("[query] nessun consenso dai peer — fallback diretto a %s", ygg.ipv6)
			}
		}

		// 3b — Fallback diretto al nodo Ygg
		if resp == nil {
			target := fmt.Sprintf("[%s]:53", ygg.ipv6)
			var err error
			resp, err = forwardDNS(msg, target, cfg.timeout)
			elapsed := time.Since(start)
			if err != nil {
				reason := classifyError(err)
				log.Printf("[query] forward diretto errore: %v", err)
				if cfg.metrics != nil {
					cfg.metrics.RecordYggQuery(ygg.format, reason, elapsed)
					cfg.metrics.RecordUpstreamError(reason)
				}
				return
			}
			trustScore  = 1
			confirmedBy = []string{ygg.ipv6}
			if cfg.metrics != nil {
				cfg.metrics.RecordYggQuery(ygg.format, "ok", elapsed)
			}
		} else if cfg.metrics != nil {
			cfg.metrics.RecordYggQuery(ygg.format, "ok", time.Since(start))
		}

	} else if strings.HasSuffix(strings.ToLower(qname), ".ygg.") {
		// I nomi .ygg non escono mai verso il DNS esterno. Niente cache:
		// il prossimo sync potrebbe far comparire il nome.
		resp = new(dns.Msg)
		resp.SetReply(msg)
		// Nome presente nel registry ma tipo non AAAA: NOERROR, non NXDOMAIN.
		known := q.Qtype != dns.TypeAAAA && cfg.names != nil && cfg.names.Resolve(qname) != nil
		if !known {
			resp.Rcode = dns.RcodeNameError
		}
		sendResponse(pc, clientAddr, resp)
		return

	} else if cfg.bypassNS != "" {
		// ── STEP 4: bypass NS per query non-Ygg ──────────────────────────────
		target := net.JoinHostPort(cfg.bypassNS, "53")
		var err error
		resp, err = forwardDNS(msg, target, cfg.timeout)
		elapsed := time.Since(start)
		if err != nil {
			reason := classifyError(err)
			if cfg.metrics != nil {
				cfg.metrics.RecordBypassQuery(reason, elapsed)
				cfg.metrics.RecordUpstreamError(reason)
			}
			return
		}
		if cfg.metrics != nil {
			cfg.metrics.RecordBypassQuery("ok", elapsed)
		}
		trustScore = 0

	} else {
		// ── STEP 5: nessun bypass — risposta vuota ────────────────────────────
		resp = new(dns.Msg)
		resp.SetReply(msg)
		if cfg.metrics != nil {
			cfg.metrics.RecordEmptyResponse()
		}
	}

	// ── STEP 6: salva in cache e rispondi ────────────────────────────────────
	if cfg.cache != nil && resp != nil {
		cfg.cache.Set(msg, resp, SetOptions{
			TrustScore:  trustScore,
			ConfirmedBy: confirmedBy,
			HasConflict: hasConflict,
		})
	}

	if resp != nil {
		sendResponse(pc, clientAddr, resp)
	}
}

func forwardDNS(msg *dns.Msg, target string, timeout time.Duration) (*dns.Msg, error) {
	client := &dns.Client{Net: "udp", Timeout: timeout}
	resp, _, err := client.Exchange(msg, target)
	return resp, err
}

func classifyError(err error) string {
	if err == nil {
		return "ok"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if strings.Contains(err.Error(), "network") || strings.Contains(err.Error(), "connection") {
		return "network"
	}
	return "other"
}

func sendResponse(pc net.PacketConn, addr net.Addr, msg *dns.Msg) {
	out, err := msg.Pack()
	if err != nil {
		log.Printf("[send] Pack: %v", err)
		return
	}
	if _, err := pc.WriteTo(out, addr); err != nil {
		log.Printf("[send] WriteTo: %v", err)
	}
}
