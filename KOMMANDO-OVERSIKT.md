# Kommando-oversikt fra loggen

Kilde: `ocsf_events_…​.csv` — 15 709 OCSF-hendelser fra en **NodeZero
(Horizon3.ai)**-kjøring, 2026-11-26 10:46 → 2026-11-27 07:16 UTC (~20,5 t).
3 080 av hendelsene inneholdt en konkret kommandolinje (`process.cmd_line`).
Målene var interne nett + domenene `hdo.no`, `hdocloud.no`, `yshdo.no`.

## Verktøy etter antall kjøringer

| Kjøringer | Verktøy | Rolle |
|----------:|---------|-------|
| 1365 | `zmap` | rask host-/port-sweep (SYN/ICMP/UDP) |
| 897 | `dig` | revers-DNS (PTR) |
| 325 | `nmap` | port- og tjenesteskann |
| 255 | `httpx` | HTTP(S)-probing |
| 108 | `python3` | web_screenshot, oxid, dnsrecon |
| 62 | `wraith` | web-crawl |
| 26 | `ldap_search.py` | LDAP-enum |
| 21 | `kerbrute` | Kerberos brukerenum |
| 16 | `smb_get_domain.py` | SMB domene-info |
| 5 | `crackmapexec` | SMB-enum |

## Moduler (OCSF `Module`), topp

DNS Reverse Lookup (4405) · Scope Discovery (4095) · Service Enumeration (1821)
· Host Discovery (1172) · HTTPX VHost Scan (832) · TCP Port Scan (822)
· HTTPX Pre Scan (406) · UDP Port Scan (405) · HTTPX Web Scan (314)
· Website Crawling (248) · Website Screenshot (224) · LDAP DC Lookup (104)
· RPC Network Address Enum (100) · Kerberos Service Verification (84)
· DNS Recon (76) · SMB Protocol Version Scan (31) · NTLM Posture (8) · Analyze AD (3)

## Representative kommandoer (maler)

**Host discovery (nmap)**
```
nmap -n -sn -PE -PP -oX - -iL scope.txt
nmap -n -sn -PU631,123,137,161,10031 --data-length 24 -T4 -oX - -iL scope.txt
```

**ZMap sweep**
```
zmap -M icmp_echoscan -r 1500 -w whitelist.txt -o zmap.out -i eno1
zmap -M tcp_synscan  -r 1500 -p 443 -w whitelist.txt -o zmap.out -i eno1
zmap -M udp -r 1500 -p 53 -w whitelist.txt -i eno1 --probe-args=hex:…(DNS VERSION.BIND)
```

**TCP-portskann (nmap)**
```
nmap -n -Pn -p21,22,23,25,53,80,135,139,443,445,3389,5985,8080 --open -T4 \
     --host-timeout 15m -iL scope.txt -oX - --exclude-ports 5060,5070
nmap -n -Pn --open -p- -T4 --host-timeout 30m --max-retries 3 \
     --min-hostgroup 32 -iL scope.txt -oX - --exclude-ports 5060,5070
```

**UDP-portskann (nmap)**
```
nmap -n -Pn -sU --open -F --max-scan-delay 1s --max-retries 3 -iL scope.txt -oX -
```

**Revers-DNS (dig)** — kjørt ~900 ganger, én per IP
```
dig @<resolver> -x <IP> -p 53 +nocookie +short
```

**DNS recon / sonevandring (dnsrecon)**
```
python3 /opt/dnsrecon/dnsrecon.py -n <resolver> -d hdo.no -t std,axfr \
     -j output.json --disable_check_bindversion
```

**HTTP-probing (httpx)**
```
/opt/h3/httpx -l hosts.txt -o output.json -r /etc/resolv.conf -config h3-httpx.yaml
/opt/h3/httpx -l hosts.txt -o output.json -config h3-httpx.yaml -H "Host: <vhost>"
```

**Web-crawl / screenshot**
```
wraith crawl -u https://<IP> -o output.json
python3 /opt/h3/web_screenshot.py -f input.txt -o output.json
```

**AD / SMB / Kerberos (krever legitimasjon/kontekst)**
```
/opt/h3/ldap_search.py -t <IP> -p 389|3268|3269|636 -g [-s]
/opt/h3/smb_get_domain.py -t <IP> -o output.json
/opt/kerbrute/kerbrute userenum -d HDO.NO --dc <IP> -v default_users.txt
crackmapexec smb <IP> [<IP> …]
python3 /opt/h3/oxid.py -t <IP> -o output.json   # RPC/OXID-adresseenum
```
