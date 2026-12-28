# Earth VM — SOC Detection Runbook

How I detected my own penetration test of the Earth VM using Suricata (IDS) on Kali and Splunk (SIEM) on macOS. This documents the actual build, start to finish.

> ⚠️ Authorized lab only — isolated host-only network, a VM I control.

## Lab Layout

| Host | Role | IP |
| --- | --- | --- |
| Kali | Attacker + Suricata IDS | 192.168.64.4 |
| Earth VM | Victim | 192.168.64.5 |
| macOS | Splunk Enterprise (SIEM) | host-only network |

Splunk can't be installed on Kali, so it runs on the Mac. All attacker↔victim traffic crosses Kali's interface, so Suricata captures it directly from there, and the logs are moved to the Mac for analysis.

## Phase 1 — Capture traffic with Suricata (on Kali)

Suricata 8.0.9, capturing on the Earth-facing interface:

```bash
# confirm the interface that shares Earth's subnet
ip -br a

# run Suricata as a daemon on that interface
sudo suricata -i eth0 -D

# confirm it's logging
sudo tail -f /var/log/suricata/eve.json
```

`eve.json` is Suricata's JSON event log — flows, alerts, HTTP, TLS, DNS — and is the single source of truth fed into Splunk.

## Phase 2 — Write custom detection rules (on Kali)

Generic rules detect generic attacks; these are tailored to *this* engagement. In `/etc/suricata/rules/local.rules`:

```
alert http any any -> any any (msg:"CUSTOM Earth VM - Nmap scanner User-Agent detected"; flow:established,to_server; http.user_agent; content:"Nmap"; nocase; classtype:web-application-attack; sid:1000001; rev:1;)

alert http any any -> any any (msg:"CUSTOM Earth VM - Rapid web requests, possible directory enumeration"; flow:established,to_server; detection_filter:track by_src, count 20, seconds 10; classtype:web-application-attack; sid:1000002; rev:1;)
```

- **sid:1000001** fires when a request carries the Nmap scanner's User-Agent.
- **sid:1000002** fires when one source makes 20+ web requests in 10 seconds (directory-enumeration pattern).

Reload Suricata with the custom rules added on top of the standard set:

```bash
sudo pkill suricata
sudo rm -f /var/run/suricata.pid          # clear any stale lock
sudo suricata -i eth0 -s /etc/suricata/rules/local.rules -D
```

## Phase 3 — Replay the attack (on Kali)

With Suricata live, re-run the attack from the pentest so there is traffic to detect:

```bash
# make sure the vhosts resolve
echo "192.168.64.5 earth.local terratest.earth.local" | sudo tee -a /etc/hosts

# recon + enumeration (the network-visible steps)
sudo nmap -sC -sV -p- 192.168.64.5
gobuster dir -u https://terratest.earth.local -w /usr/share/wordlists/dirb/common.txt -k
curl -sk https://terratest.earth.local/testingnotes.txt
curl -sk https://earth.local/robots.txt

# confirm the attack (and the custom rule) landed in the log
sudo grep 192.168.64.5 /var/log/suricata/eve.json | tail
sudo grep "CUSTOM Earth" /var/log/suricata/eve.json
```

## Phase 4 — Move logs to Splunk (Kali → Mac)

```bash
# on Kali: make the log readable for copying
sudo chmod 644 /var/log/suricata/eve.json

# on the Mac: pull the log across
scp hridi@192.168.64.4:/var/log/suricata/eve.json ~/Desktop/eve.json
```

## Phase 5 — Ingest into Splunk (on macOS)

1. Start Splunk and open the web UI:
   ```bash
   /Applications/Splunk/bin/splunk start --accept-license
   ```
   Then browse to `http://localhost:8000`.
2. **Settings → Add Data → Upload** → select `~/Desktop/eve.json`.
3. Set **sourcetype = `_json`** (auto-parses Suricata's JSON into fields — `event_type`, `src_ip`, `alert.signature`, etc.).
4. Finish the wizard, then verify:
   ```spl
   source="*eve.json*" alert.signature="CUSTOM*"
   | table _time, alert.signature, src_ip, dest_ip
   ```

> **Clean-data note:** re-uploading `eve.json` duplicates events. To reset before a final ingest:
> ```bash
> /Applications/Splunk/bin/splunk stop
> /Applications/Splunk/bin/splunk clean eventdata -f
> /Applications/Splunk/bin/splunk start
> ```
> then upload once.

## Phase 6 — Build the dashboard (on macOS)

Create a **Classic** dashboard, then one panel per search (see `searches.md`). For each: run the search → set the view (timechart = Visualization/Column; the rest = Statistics/table) → **Save As → Dashboard Panel**. Panels:

1. Alerts Over Time
2. Top Alert Signatures
3. Custom Rule Detections
4. Recon HTTP Requests
5. TLS / Encrypted Sessions
6. Attacker to Victim Traffic Flows

Set the time range to cover the replay (e.g. Last 24 hours), then screenshot the dashboard.

## Limitation

Suricata sees encrypted TLS as metadata only — who, when, how much, not *what*. The admin login, the recovered credential, and the command injection are HTTPS, so they appear as TLS flows with no visible payload. Real SOC teams close this gap with host and application logs; naming the blind spot is part of understanding the tooling.

## Result

A single attacker IP (192.168.64.4) is shown scanning, enumerating, and attacking the victim (192.168.64.5), caught by both the Emerging Threats ruleset and two custom rules written for this attack — the defensive mirror of the [Earth VM penetration test](../earth-pentest).
