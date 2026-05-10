#!/bin/bash

# --- Configurazione ---
BIN_NAME="yggdns"
CONF_DIR="/etc/yggdns"
USER_NAME="yggdns"
CACHE_PATH="$CONF_DIR/cache.db"
UPSTREAM_DNS="8.8.8.8"

# Controllo privilegi
if [ "$EUID" -ne 0 ]; then 
  echo "Per favore, esegui come root (sudo ./install.sh)"
  exit 1
fi

echo "=== Inizio installazione $BIN_NAME ==="

# 1. Copia del binario
if [ -f "./$BIN_NAME" ]; then
    cp "./$BIN_NAME" /usr/local/bin/
    chmod +x /usr/local/bin/$BIN_NAME
    echo "[OK] Binario copiato in /usr/local/bin"
else
    echo "[ERRORE] Binario $BIN_NAME non trovato nella cartella corrente!"
    exit 1
fi

# 2. Creazione cartella configurazione
mkdir -p $CONF_DIR
echo "[OK] Cartella $CONF_DIR creata"

# 3. Recupero parametri da Yggdrasil
echo "Recupero indirizzo IPv6 da yggdrasilctl..."
YGG_IP=$(yggdrasilctl getSelf | grep -oP '(?<=Address: )[0-9a-f:]+')

if [ -z "$YGG_IP" ]; then
    echo "[ATTENZIONE] Impossibile recuperare l'IP da yggdrasilctl. Yggdrasil è attivo?"
    echo "Inserisci l'IPv6 manualmente o premi Invio per saltare:"
    read YGG_IP
fi

# 4. Creazione Servizio Systemd
echo "Creazione servizio systemd..."
cat <<EOF > /etc/systemd/system/$BIN_NAME.service
[Unit]
Description=YggDNS Proxy Service
After=network.target yggdrasil.service

[Service]
Type=simple
# Permette all'utente non-root di bindare la porta 53
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/$BIN_NAME \\
    -a "$YGG_IP" \\
    -p 53 \\
    -cache "$CACHE_PATH" \\
    -b "$UPSTREAM_DNS" \\
    -log ""
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

# 7. Check finale e avvio
systemctl daemon-reload
systemctl enable --now yggdns.service
echo "[OK] Configurazione systemd completata"

echo "------------------------------------------------"
echo "Installazione completata con successo!"
echo "Comandi utili:"
echo "  Avvia: sudo systemctl start $BIN_NAME"
echo "  Stato: sudo systemctl status $BIN_NAME"
echo "  Log:   journalctl -u $BIN_NAME -f"
echo "------------------------------------------------"
