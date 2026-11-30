# ReconDeck

En liten web-app (Flask + SQLite, mørkt UI) som kjører de samme
recon-kommandoene som ble funnet i den analyserte OCSF-loggen fra en
**NodeZero (Horizon3.ai)**-kjøring. Du definerer et scope, velger moduler,
og appen kjører verktøyene mot scopet, parser output og viser funn.

> ⚠️ **Kun autorisert bruk.** Kjør bare mot nett og verter du eier eller har
> skriftlig tillatelse til å teste. Aktiv skanning kan forstyrre tjenester og
> er ulovlig uten samtykke. Appen krever at du huker av for tillatelse før hver
> kjøring, men det ansvaret er ditt.

## Hva loggen inneholdt

Loggen var en ~20 timers autonom intern pentest (26.–27. nov 2026) mot private
nett. Disse verktøyene/fasene ble brukt (de appen gjenskaper står i **fet**):

| Fase (OCSF-modul)        | Verktøy        | I appen |
|--------------------------|----------------|:-------:|
| Host Discovery           | **nmap** `-sn` ping-sweep | ✅ |
| Scope / ZMap sweep       | **zmap** SYN/ICMP | ✅ |
| TCP Port Scan (top/full) | **nmap** `-p…` / `-p-` | ✅ |
| UDP Port Scan            | **nmap** `-sU` | ✅ |
| Service Enumeration      | **nmap** `-sV` | ✅ |
| DNS Reverse Lookup       | **dig** `-x +short` | ✅ |
| DNS Recon / AXFR         | **dnsrecon** | ✅ |
| HTTPX Web/VHost Scan     | **httpx** | ✅ |
| Website Crawl / Screenshot | wraith / web_screenshot.py | – |
| AD/SMB/Kerberos-enum     | ldap_search, smb_get_domain, kerbrute, crackmapexec | – |

De siste to radene (crawl/screenshot og AD-/kredential-enumerering) er tatt med
i oversikten, men er bevisst ikke bygget inn som ferdige knapper – de krever
egne verktøy og, for AD-delen, legitimasjon og en helt annen autorisasjons-
avklaring. Arkitekturen er modulær (`modules.py`), så du kan legge til egne
moduler hvis du trenger dem i et autorisert oppdrag.

## Kjøre lokalt

```bash
pip install -r requirements.txt
# trenger nmap, zmap, dig, httpx, dnsrecon på PATH for faktiske skann
python3 app.py
# åpne http://127.0.0.1:8800
```

Mangler et verktøy, markeres den modulen som `skipped` – appen krasjer ikke.

## Docker (f.eks. Raspberry Pi)

```bash
docker build -t recondeck .
docker run --rm -p 8800:8800 \
  --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v $PWD/data:/app/runs \
  recondeck
```

`NET_RAW`/`NET_ADMIN` trengs for nmap/zmap SYN-skann. For zmap må du oppgi
riktig nettverkskort i UI-et (standard `eth0`).

## Arkitektur

```
app.py        Flask-ruter + jobb-start (egen tråd per jobb)
modules.py    Scan-moduler: kommando-maler hentet rett fra loggen
scanner.py    Kjøremotor: scope-validering, subprocess (ingen shell), binær-sjekk
parsers.py    nmap XML / dig / httpx / zmap → strukturerte funn
db.py         SQLite: jobs, commands, findings
templates/    Mørkt UI (oversikt, ny skanning, jobbvisning med live-fremdrift)
```

### Sikkerhet i selve appen
- Alle kommandoer kjøres med argument-liste (`subprocess.run`, **ikke** `shell=True`).
- Scope valideres: kun gyldig IP/CIDR/hostnavn slipper gjennom; linjer med
  shell-metategn (`; | & $ \` ( )` osv.) forkastes.
- PTR-ekspansjon har tak (4096 IP-er) for å unngå å sprenge store CIDR.
- Bind til `127.0.0.1` som standard; eksponer bare bak autentisering/VPN.

## Eksport
`GET /api/job/<id>/export` gir funnene som JSON (lett å mate inn i et regneark
eller videre pipeline).
