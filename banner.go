// yggdns v1.03
/*
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */
// banner.go — banner di avvio e menu di aiuto (-h), stile DOS anni '90

package main

import "fmt"

func printBanner() {
	fmt.Println(`
 ██╗   ██╗ ██████╗  ██████╗ ██████╗ ███╗   ██╗███████╗
 ╚██╗ ██╔╝██╔════╝ ██╔════╝ ██╔══██╗████╗  ██║██╔════╝
  ╚████╔╝ ██║  ███╗██║  ███╗██║  ██║██╔██╗ ██║███████╗
   ╚██╔╝  ██║   ██║██║   ██║██║  ██║██║╚██╗██║╚════██║
    ██║   ╚██████╔╝╚██████╔╝██████╔╝██║ ╚████║███████║
    ╚═╝    ╚═════╝  ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝`)
	line := "══════════════════════════════════════════════════════════════════"
	row := func(s string) { fmt.Printf(" ║  %-62s  ║\n", s) }
	fmt.Println(" ╔" + line + "╗")
	row(fmt.Sprintf("YggDNS Proxy  v%s   by %s   (c) %s", VERSION, AUTHOR, YEAR))
	row("DNS distribuito per la rete Yggdrasil")
	row("Licenza: GNU GPL v2 o successiva - NESSUNA GARANZIA")
	row("Port in Go di yggNS ")
	fmt.Println(" ╚" + line + "╝")
}

func printUsage() {
	printBanner()
	fmt.Print(`
 UTILIZZO:
   yggdns [opzioni]

 RETE:
   -a <ipv6>            Indirizzo di ascolto            (default: ::1)
   -p <porta>           Porta UDP                       (default: 53)
   -b <ip>              DNS per le query non .ygg       (default: 8.8.8.8)
                        -b "" = nessun bypass
   -t <secondi>         Timeout upstream                (default: 5)

 CACHE:
   -cache <path>        Database SQLite                 (default: cache.db)
   -max-ttl <secondi>   TTL massimo                     (default: 3600)
   -min-ttl <secondi>   TTL minimo                      (default: 5)
   -default-ttl <sec>   TTL per risposte senza record   (default: 120)

 NOMI E CONSENSO:
   -names <path>        names.json locale da pubblicare
   -peers <path>        File JSON dei peer statici
   -min-trust <n>       Trust minimo per servire        (default: 2)
   -publish-port <n>    Porta HTTP di names.json        (default: 5555)

 LOG E METRICHE:
   -log <path>          File di log                     (default: stderr)
   -metrics-addr <a:p>  Indirizzo /metrics              (default: 127.0.0.1:9153)
                        "" = disabilitato

 INFORMAZIONI:
   -v                   Mostra la versione ed esce
   -h                   Mostra questo aiuto ed esce

 ESEMPIO:
   yggdns -a 201:xxxx::1 -cache /etc/yggdns/cache.db \
          -names /etc/yggdns/names.json -min-trust 1

`)
}
