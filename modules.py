"""
Scan-moduler for ReconDeck.

Hver modul speiler en fase fra NodeZero-loggen som ble analysert.
Kommandoene bygges fra maler funnet i loggen (kildekommentar over hver modul).
Alle kommandoer kjøres via subprocess med argument-lister (ingen shell=True),
slik at scope-verdier ikke kan injisere shell-metategn.
"""

from dataclasses import dataclass, field
from typing import Callable, List, Dict


@dataclass
class Module:
    key: str
    name: str
    category: str
    binary: str              # binær som må finnes på PATH / i image
    description: str
    # build(ctx) -> liste av (label, argv) som skal kjøres
    build: Callable
    needs_scope_file: bool = False   # skriver scope.txt og sender -iL
    parser: str = "raw"              # hvilken parser som brukes på stdout


# ---------------------------------------------------------------------------
# Kontekst som sendes til hver build()-funksjon
# ---------------------------------------------------------------------------
@dataclass
class ScanContext:
    targets: List[str]            # IP-er / CIDR / hostnavn fra scope
    scope_file: str               # path til skrevet scope.txt
    hosts_file: str               # path til live hosts (for http-faser)
    workdir: str
    iface: str = "eth0"           # for zmap
    resolver: str = ""            # DNS-resolver (dig/httpx)
    domains: List[str] = field(default_factory=list)  # for dnsrecon/kerbrute
    extra: Dict = field(default_factory=dict)


# ===========================================================================
# RECON-FASER  (de samme som i loggen)
# ===========================================================================

# Kilde: nmap -n -sn -PE -PP -oX - -iL scope.txt
#        nmap -n -sn -PU631,123,137,161,10031 --data-length 24 -T4 -oX - -iL scope.txt
def _host_discovery(ctx: ScanContext):
    return [
        ("ICMP ping sweep",
         ["nmap", "-n", "-sn", "-PE", "-PP", "-oX", "-", "-iL", ctx.scope_file]),
        ("UDP ping sweep",
         ["nmap", "-n", "-sn", "-PU631,123,137,161,10031", "--data-length", "24",
          "-T4", "-oX", "-", "-iL", ctx.scope_file]),
    ]


# Kilde: zmap -M icmp_echoscan / tcp_synscan -r 1500 -p <port> -w whitelist.txt -o zmap.out -i eno1
def _zmap_sweep(ctx: ScanContext):
    wl = f"{ctx.workdir}/whitelist.txt"
    out = []
    out.append(("ZMap ICMP echo",
                ["zmap", "-M", "icmp_echoscan", "-r", "1500",
                 "-w", wl, "-o", f"{ctx.workdir}/zmap_icmp.out", "-i", ctx.iface]))
    for port in ("80", "443", "53"):
        out.append((f"ZMap TCP SYN :{port}",
                    ["zmap", "-M", "tcp_synscan", "-r", "1500", "-p", port,
                     "-w", wl, "-o", f"{ctx.workdir}/zmap_{port}.out", "-i", ctx.iface]))
    return out


# Kilde: nmap -n -Pn -p21,22,23,... --open -T4 --host-timeout 15m -iL scope.txt -oX - --exclude-ports 5060,5070
def _tcp_top_ports(ctx: ScanContext):
    ports = "21,22,23,25,53,80,135,139,443,445,3389,5985,8080"
    return [("TCP top-ports",
             ["nmap", "-n", "-Pn", "-p", ports, "--open", "-T4",
              "--host-timeout", "15m", "-iL", ctx.scope_file, "-oX", "-",
              "--exclude-ports", "5060,5070"])]


# Kilde: nmap -n -Pn --open -p- -T4 --host-timeout 30m --max-retries 3 --min-hostgroup 32 -iL scope.txt -oX - --exclude-ports 5060,5070
def _tcp_all_ports(ctx: ScanContext):
    return [("TCP full port scan",
             ["nmap", "-n", "-Pn", "--open", "-p-", "-T4", "--host-timeout", "30m",
              "--max-retries", "3", "--min-hostgroup", "32",
              "-iL", ctx.scope_file, "-oX", "-", "--exclude-ports", "5060,5070"])]


# Kilde: nmap -n -Pn -sU --open -F --max-scan-delay 1s --max-retries 3 -iL scope.txt -oX -
def _udp_ports(ctx: ScanContext):
    return [("UDP port scan (top)",
             ["nmap", "-n", "-Pn", "-sU", "--open", "-F", "--max-scan-delay", "1s",
              "--max-retries", "3", "-iL", ctx.scope_file, "-oX", "-"])]


# Kilde: nmap med -sV for service enumeration (Service Enumeration-modul i loggen)
def _service_enum(ctx: ScanContext):
    return [("Service/version enumeration",
             ["nmap", "-n", "-Pn", "-sV", "--open", "-T4",
              "--host-timeout", "15m", "-iL", ctx.scope_file, "-oX", "-"])]


# Kilde: dig @<resolver> -x <IP> -p 53 +nocookie +short   (DNS Reverse Lookup, 4405 ganger)
def _dns_reverse(ctx: ScanContext):
    resolver = ctx.resolver or "1.1.1.1"
    cmds = []
    for ip in ctx.extra.get("hosts", ctx.targets)[:4096]:
        cmds.append((f"PTR {ip}",
                     ["dig", f"@{resolver}", "-x", ip, "-p", "53",
                      "+nocookie", "+short"]))
    return cmds


# Kilde: python3 /opt/dnsrecon/dnsrecon.py -n <IP> -d <domain> -t std,axfr -j output.json --disable_check_bindversion
def _dns_recon(ctx: ScanContext):
    resolver = ctx.resolver or "1.1.1.1"
    cmds = []
    for dom in ctx.domains:
        cmds.append((f"dnsrecon {dom}",
                     ["dnsrecon", "-n", resolver, "-d", dom, "-t", "std,axfr",
                      "-j", f"{ctx.workdir}/dnsrecon_{dom}.json",
                      "--disable_check_bindversion"]))
    return cmds


# Kilde: /opt/h3/httpx -l hosts.txt -o output.json ... (HTTPX Web Scan)
def _http_probe(ctx: ScanContext):
    return [("HTTP service probe (httpx)",
             ["httpx", "-l", ctx.hosts_file, "-json",
              "-o", f"{ctx.workdir}/httpx.json",
              "-title", "-status-code", "-tech-detect", "-web-server",
              "-timeout", "5"])]


MODULES: Dict[str, Module] = {m.key: m for m in [
    Module("host_discovery", "Host Discovery", "discovery", "nmap",
           "Finn levende verter via ICMP/UDP ping-sweep.", _host_discovery,
           needs_scope_file=True, parser="nmap_hosts"),
    Module("zmap_sweep", "ZMap Sweep", "discovery", "zmap",
           "Rask Internett-skala sweep (ICMP + TCP SYN på 80/443/53).", _zmap_sweep,
           needs_scope_file=True, parser="zmap"),
    Module("tcp_top", "TCP Top Ports", "portscan", "nmap",
           "Skann 13 vanligste TCP-porter, kun åpne.", _tcp_top_ports,
           needs_scope_file=True, parser="nmap_ports"),
    Module("tcp_all", "TCP Full Scan", "portscan", "nmap",
           "Full TCP-portskann (-p-).", _tcp_all_ports,
           needs_scope_file=True, parser="nmap_ports"),
    Module("udp_ports", "UDP Ports", "portscan", "nmap",
           "Skann vanligste UDP-porter.", _udp_ports,
           needs_scope_file=True, parser="nmap_ports"),
    Module("service_enum", "Service Enumeration", "enum", "nmap",
           "Versjons-/tjenestedeteksjon (-sV) på åpne porter.", _service_enum,
           needs_scope_file=True, parser="nmap_services"),
    Module("dns_reverse", "DNS Reverse Lookup", "dns", "dig",
           "PTR-oppslag for alle IP-er i scope.", _dns_reverse, parser="dig_ptr"),
    Module("dns_recon", "DNS Recon", "dns", "dnsrecon",
           "Standard + AXFR DNS-recon per domene.", _dns_recon, parser="raw"),
    Module("http_probe", "HTTP Probe", "web", "httpx",
           "Probe live HTTP(S)-tjenester: tittel, status, teknologi.", _http_probe,
           parser="httpx"),
]}

CATEGORIES = ["discovery", "portscan", "enum", "dns", "web"]
