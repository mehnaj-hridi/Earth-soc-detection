# Splunk Searches (SPL)

The six searches behind each dashboard panel. All data is Suricata `eve.json` ingested into Splunk; `192.168.64.4` is the attacker (Kali), `192.168.64.5` is the victim (Earth VM).

## Panel 1 — Alerts Over Time (column chart)
```spl
source="*eve.json*" event_type="alert" dest_ip="192.168.64.5"
| timechart span=1m count by alert.category
```

## Panel 2 — Top Alert Signatures (table)
```spl
source="*eve.json*" event_type="alert" dest_ip="192.168.64.5"
| stats count by alert.signature, alert.severity, src_ip, dest_ip
| sort -count
```

## Panel 3 — Custom Rule Detections (table)
```spl
source="*eve.json*" alert.signature="CUSTOM*"
| table _time, alert.signature, src_ip, dest_ip
```

## Panel 4 — Recon HTTP Requests (table)
```spl
source="*eve.json*" event_type="http" dest_ip="192.168.64.5"
| table _time, src_ip, http.hostname, http.url, http.status
| sort _time
```

## Panel 5 — TLS / Encrypted Sessions (table)
```spl
source="*eve.json*" event_type="tls" dest_ip="192.168.64.5"
| table _time, src_ip, tls.sni, tls.version
| sort _time
```

## Panel 6 — Attacker to Victim Traffic Flows (table)
```spl
source="*eve.json*" event_type="flow" dest_ip="192.168.64.5"
| stats count by src_ip, dest_ip, proto
| sort -count
```
