"""Parsere som gjør rå verktøy-output om til strukturerte funn."""
import json
import xml.etree.ElementTree as ET


def parse_nmap_xml(stdout: str):
    """Returner liste av {ip, hostname, ports:[{port,proto,state,service,product,version}]}."""
    hosts = []
    stdout = stdout.strip()
    if not stdout.startswith("<"):
        return hosts
    try:
        root = ET.fromstring(stdout)
    except ET.ParseError:
        return hosts
    for h in root.findall("host"):
        state = h.find("status")
        if state is not None and state.get("state") != "up":
            continue
        ip = ""
        for addr in h.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = addr.get("addr")
        hostname = ""
        hn = h.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name", "")
        ports = []
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = p.find("service")
            ports.append({
                "port": int(p.get("portid")),
                "proto": p.get("protocol"),
                "state": st.get("state"),
                "service": (svc.get("name") if svc is not None else "") or "",
                "product": (svc.get("product") if svc is not None else "") or "",
                "version": (svc.get("version") if svc is not None else "") or "",
            })
        hosts.append({"ip": ip, "hostname": hostname, "ports": ports})
    return hosts


def parse_dig_ptr(label: str, stdout: str):
    """label er 'PTR <ip>'. stdout er +short-svaret."""
    ip = label.replace("PTR ", "").strip()
    names = [l.strip().rstrip(".") for l in stdout.splitlines() if l.strip()]
    if not names:
        return None
    return {"ip": ip, "names": names}


def parse_httpx(workfile: str):
    """httpx -json skriver én JSON per linje til fila."""
    out = []
    try:
        with open(workfile) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        pass
    return out


def summarize(parser: str, label: str, stdout: str, workdir: str):
    """Lag en kort, strukturert oppsummering for lagring/visning."""
    if parser in ("nmap_hosts", "nmap_ports", "nmap_services"):
        hosts = parse_nmap_xml(stdout)
        return {"type": "nmap", "hosts": hosts,
                "count": sum(len(h["ports"]) for h in hosts) or len(hosts)}
    if parser == "dig_ptr":
        r = parse_dig_ptr(label, stdout)
        return {"type": "ptr", "result": r, "count": 1 if r else 0}
    if parser == "httpx":
        rows = parse_httpx(f"{workdir}/httpx.json")
        return {"type": "httpx", "rows": rows, "count": len(rows)}
    if parser == "zmap":
        ips = [l.strip() for l in stdout.splitlines() if l.strip()]
        return {"type": "zmap", "ips": ips, "count": len(ips)}
    return {"type": "raw", "text": stdout[:20000],
            "count": len(stdout.splitlines())}
