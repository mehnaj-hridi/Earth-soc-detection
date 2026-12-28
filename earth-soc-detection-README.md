# Earth VM — SOC Detection (Suricata + Splunk)

The **defensive counterpart** to my [Earth VM penetration test](../earth-pentest). I replayed my own attack against the same VM while running a detection pipeline — **Suricata IDS** capturing traffic on Kali, forwarded into **Splunk** on macOS — and built a dashboard that identifies the attack from the defender's side, including **custom-authored detection rules**.

> ⚠️ **Authorized lab only.** All activity was performed in my own isolated host-only lab against a VM I control.

## Architecture

```
Kali (attacker + Suricata IDS)  --->  Earth VM (victim)
          |
       eve.json
          |
          v
   Splunk Enterprise (macOS)  --->  Dashboard + custom alerts
```

All attacker↔victim traffic crosses Kali's own interface, so Suricata captures it directly. Logs (`eve.json`) are moved to Splunk, parsed as JSON, and visualized.

## Tools

`Suricata 8.0.9` (IDS) · `Splunk Enterprise` (SIEM) · Emerging Threats ruleset · custom Suricata rules · SPL (Splunk search language)

## Dashboard — what it detects

| Panel | What it proves |
| --- | --- |
| **Alerts Over Time** | Anomaly detection — flat baseline, sharp spike at the attack |
| **Top Alert Signatures** | Built-in ET rules **+ my custom rules**, attacker → victim |
| **Custom Rule Detections** | My own Suricata rules firing on the live attack |
| **Recon HTTP Requests** | The scanner's URL probing footprint (`/.git/HEAD`, etc.) |
| **TLS / Encrypted Sessions** | Encrypted exploitation steps — visible as metadata only |
| **Attacker → Victim Flows** | Full port-scan volume from one source IP |

## Custom Detection Rules

The core of this project — not just running an IDS, but writing detection logic for *this* attack (`rules/local.rules`):

```
alert http any any -> any any (msg:"CUSTOM Earth VM - Nmap scanner User-Agent detected"; flow:established,to_server; http.user_agent; content:"Nmap"; nocase; classtype:web-application-attack; sid:1000001; rev:1;)

alert http any any -> any any (msg:"CUSTOM Earth VM - Rapid web requests, possible directory enumeration"; flow:established,to_server; detection_filter:track by_src, count 20, seconds 10; classtype:web-application-attack; sid:1000002; rev:1;)
```

## Attack → Detection Mapping

| Pentest phase | Attacker action | Detected as |
| --- | --- | --- |
| Recon | `nmap -p-` port scan | Huge TCP flow count (Flows panel) |
| Recon | nmap service scan | `ET SCAN Nmap User-Agent` + custom rule |
| Enumeration | directory probing | HTTP 403/404 burst (HTTP panel) |
| Exploitation | HTTPS to admin panel | Encrypted TLS sessions (metadata only) |

## Limitation (stated honestly)

A network IDS sees encrypted TLS as **metadata only** — who, when, and how much, but not *what*. The admin login, the recovered credential, and the command injection are invisible at the packet level because the app is HTTPS. This is precisely why production SOC teams layer in host and application logs. Acknowledging this blind spot is part of understanding the tooling.

## Repository Contents

- `rules/local.rules` — my custom Suricata detection rules
- `splunk/dashboard.json` — exported Splunk dashboard definition (config-as-code)
- `searches.md` — the SPL queries behind each panel
- `runbook.md` — full build/setup runbook
- `screenshots/` — dashboard + custom-rule-firing evidence

## Companion Project

The offensive engagement this detects is documented in **earth-pentest**.
