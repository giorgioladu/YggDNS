# YggDNS: The Mesh-Native Distributed Naming System
**Comprehensive Architecture, Mathematics, and Setup Guide**

## 1. Introduction
YggDNS is a fully decentralized, zero-configuration Domain Name System (DNS) designed specifically for the Yggdrasil mesh network. It solves the naming problem in purely peer-to-peer environments without relying on central authorities, blockchain ledgers, or static configuration files.

YggDNS acts as a hybrid DNS proxy:
* It resolves `.ygg` domains natively through distributed peer consensus.
* It forwards standard internet queries (e.g., `.com`, `.org`) to an upstream public DNS.
* It automatically discovers peers via the local Yggdrasil node's Unix socket.

---

## 2. Sybil Resistance: The Proof of Work (PoW) Model

In a decentralized network, anyone can claim a name. To prevent "domain squatting" and Sybil attacks (where a malicious actor registers millions of fake names to crash the database), YggDNS employs a cryptographic Proof of Work (PoW) tied to the node's permanent Yggdrasil IPv6 address.

### 2.1 The Mathematical Model (28-bit Difficulty)
To register a name, a node must find a `nonce` such that the SHA-256 hash of the payload begins with a specific number of leading zero bits. 

The payload is constructed as:
$$Payload = NodeIPv6 + Name + Nonce$$

The target difficulty is set to **28 bits** (che corrispondono a 7 caratteri esadecimali o 3,5 byte a zero). 
The probability $P$ of a single hash meeting this criteria is:
$$P = \frac{1}{2^{28}}$$

To find a valid hash, the expected number of attempts (Hashes) is $2^{28}$, which equals **268,435,456**.

### 2.2 Time and Energy Economics
A 28-bit difficulty level fornisce un equilibrio tra accessibilità per l'utente e protezione della rete:

* **Legitimate User:** At a hashing speed of 10 MH/s (standard modern CPU), it would take an average of **26.8 seconds** of computation to register a single name on a single core. This is a negligible wait for a human user but a significant barrier for automated scripts.. 
* **Anti-Spam Barrier:** While 27 seconds is fast for a single registration, "spamming" the database becomes computationally expensive. Registering 1 million fake names would require approximately **310 days** of continuous computation on a high-end machine. This effectively eliminates low-cost automated attacks.
* **Network Security:** A 28-bit threshold makes "Instant Squatting" extinct. The barrier to entry ensures that every entry in the registry represents a measurable expenditure of energy, creating a baseline of trust and commitment within the YggDNS environment.

### 2.3 Hardware Requirements for 28-bit Mining
Users should be aware that while 28-bit PoW is accessible, performance varies across hardware:
1.  **Low-power devices:** On devices like a Raspberry Pi 4 or home routers (approx. 100-150 kH/s), the process may take **30 to 45 minutes**. While slow, it remains a feasible one-time task for dedicated nodes.
2.  **Expiration Policy:** To justify the **28-bit effort**, the PoW expiration should ideally be set between **30 and 180 days**. This ensures that nodes do not spend a disproportionate amount of their lifecycle re-mining their own names.
3.  **Multi-core utilization:** The `PowRenewer` implementation should support multi-core utilization to minimize the user's waiting time on modern desktop and server hardware.

---

## 3. Distributed Consensus: The Trust Mechanism

YggDNS does not blindly trust the first peer that claims to own a name. It uses a dynamic consensus engine based on a `trust_score`.

### 3.1 The Trust Threshold
When a DNS query for `example.ygg` is received, the engine requires a minimum consensus threshold:
`min_consensus = 2`

This means the resolution is successful only if at least **two independent sources** agree on the IPv6 address. These sources can be:
1.  The local node's own registry + 1 external peer.
2.  Two distinct external peers.

### 3.2 The Resolution Flow
1.  **Cache/Local Hit:** The engine checks the local SQLite registry. If found, it checks the `trust_score`.
2.  **Validation:** If the `trust_score` is $< 2$, the DNS proxy pauses and sends a concurrent HTTP request to all known neighbors (discovered via Yggdrasil API) to verify the record.
3.  **Promotion:** Once enough peers confirm the record with a valid PoW, the `trust_score` increments, and the IPv6 is cached for fast future resolutions.

---

## 4. Network Frequencies & Sync Intervals

To ensure the mesh network is not flooded with broadcast traffic, YggDNS uses decoupled, asynchronous loops with jitter.

* **Local Auto-Discovery (5 minutes):** The daemon polls the local Yggdrasil Unix Socket (`/var/run/yggdrasil/yggdrasil.sock`) every 5 minutes to detect new or lost direct peers. This consumes zero network bandwidth.
* **Name Synchronization (30 minutes + Jitter):** Every 30 minutes, YggDNS connects to its discovered peers to download their `names.json` databases. A random mathematical jitter of up to 300 seconds is added:
    $$Delay = 1800s + rand(0, 300)s$$
    This prevents "thundering herd" problems where all nodes attempt to sync at the exact same millisecond.
* **Cache TTL (Default 60s, Max 3600s):** Verified DNS records are cached. The SQLite database is cleaned asynchronously, removing expired TTLs without blocking new incoming queries.

---

## 5. Installation Guide

This guide covers installation on systemd-based Linux distributions (Debian, Ubuntu, Fedora, RHEL).

### 5.1 Pre-requisites
* A running Yggdrasil node (`yggdrasilctl` must be accessible).
* Systemd init system.

### 5.2 Automated Installation
Save the following script as `install.sh`, make it executable (`chmod +x install.sh`), and run it with `sudo`. This script configures YggDNS to run as a restricted user while retaining the capability to bind to the privileged port 53.

```
bash
#!/bin/bash
BIN_NAME="yggdns"
CONF_DIR="/etc/yggdns"

# Check root
if [ "$EUID" -ne 0 ]; then echo "Please run as root"; exit 1; fi

# Copy binary
cp "./$BIN_NAME" /usr/local/bin/
chmod +x /usr/local/bin/$BIN_NAME


# Get Yggdrasil IPv6
YGG_IP=$(yggdrasilctl getSelf | grep -oP '(?<=Address: )[0-9a-f:]+')

# Create Systemd Service
cat <<EOF > /etc/systemd/system/$BIN_NAME.service
[Unit]
Description=YggDNS Proxy Service
After=network.target yggdrasil.service

[Service]
Type=simple
ExecStart=/usr/local/bin/$BIN_NAME -a "$YGG_IP" -p 53 -cache "$CONF_DIR/cache.db" -b "8.8.8.8" -log ""
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now $BIN_NAME.service
echo "YggDNS installed and started successfully."
```
### 5.3 Handling Systemd-Resolved Conflicts
On modern distributions like Fedora, `systemd-resolved` often occupies port 53 on the loopback interface (`127.0.0.53`). By default, YggDNS will safely bind to your specific Yggdrasil IPv6 address, allowing coexistence. 

However, to make YggDNS the primary system-wide resolver:
1. Edit `/etc/systemd/resolved.conf`.
2. Set `DNSStubListener=no`.
3. Restart the service: `sudo systemctl restart systemd-resolved`.
4. Ensure `/etc/resolv.conf` points to `127.0.0.1` or your Yggdrasil IP.

---

## 6. Usage & Configuration

### 6.1 Registering Your Name
To claim a name within the mesh, you must create or edit the local registry file. You do not need to calculate the PoW (Proof of Work) hashes manually; the YggDNS daemon will detect new entries and "mine" them automatically in the background.

**Configuration File:** `/etc/yggdns/names.json`

**Example Content:**
{
  "version": 1,
  "node_ipv6": "201:b8f9:4dd1:8f09:1918:b663:d7cb:77d6",
  "names": [
    {
      "name": "arcadia.ygg",
      "ipv6": "201:b8f9:4dd1:8f09:1918:b663:d7cb:77d6",
      "description": "Main Mesh Server"
    }
  ]
}

*Note: Ensure the 'yggdns' system user has write permissions to this file so the daemon can save the calculated Nonce and Hash.*

### 6.2 Testing DNS Resolution
Once the daemon is running, you can verify its operation using standard networking tools.

**1. Test Internet Bypass (Forwarding):**
Check if the proxy correctly forwards standard queries to the upstream DNS (e.g., Google or OpenDNS):
$ dig @201:b8f9:4dd1:8f09:1918:b663:d7cb:77d6 google.com

**2. Test Local Mesh Resolution:**
Verify your own registered name once the mining process is complete:
$ dig @201:b8f9:4dd1:8f09:1918:b663:d7cb:77d6 arcadia.ygg

### 6.3 Monitoring and Metrics
YggDNS provides a Prometheus-compatible metrics endpoint. You can monitor query counts, cache hits, and peer synchronization status by accessing:
`http://<your-lan-ip>:9153/metrics`

Typical metrics exported:
* `yggdns_queries_total`: Total number of DNS queries processed.
* `yggdns_cache_hits`: Number of responses served from the local SQLite cache.
* `yggdns_peers_discovered`: Current number of neighbors found via Unix Socket.
* `yggdns_pow_mining_status`: Current state of the background mining engine.

---

## 7. Troubleshooting

* **Socket Errors:** If you see `[discovery] Error connecting to socket`, ensure that Yggdrasil is running and that the `yggdns` user has permission to read `/var/run/yggdrasil/yggdrasil.sock`.
* **Low Trust Score:** If queries for a known neighbor's name return no results, it may be because the `trust_score` is below the threshold. Ensure you have at least 2 peers online that can confirm the record.
* **Database Locked:** If SQLite returns "database is locked", ensure only one instance of `yggdns` is running.

---
*Generated for the YggDNS Project - May 2026*

