"""Kjøremotor: tar en jobb, bygger kommandoer fra moduler, kjører dem trygt."""
import os
import shutil
import subprocess
import threading
import time
import json
import ipaddress

import db
import parsers
from modules import MODULES, ScanContext

MAX_OUTPUT = 200_000          # tak på lagret stdout/stderr per kommando
DEFAULT_TIMEOUT = int(os.environ.get("RECONDECK_CMD_TIMEOUT", "2400"))  # 40 min

_RUNNING = set()
_LOCK = threading.Lock()


def _valid_target(t: str) -> bool:
    """Godta IP, CIDR eller enkelt hostnavn. Avvis alt som ligner shell-metategn."""
    t = t.strip()
    if not t or any(c in t for c in " \t;|&$`<>()\n\"'\\"):
        return False
    try:
        ipaddress.ip_network(t, strict=False)
        return True
    except ValueError:
        pass
    # enkelt hostnavn
    return all(part and all(ch.isalnum() or ch in "-_." for ch in part)
               for part in [t])


def parse_scope(scope_text: str):
    targets, bad = [], []
    for line in scope_text.replace(",", "\n").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if _valid_target(line):
            targets.append(line)
        else:
            bad.append(line)
    return targets, bad


def expand_hosts(targets, cap=4096):
    """Ekspander CIDR til enkelt-IP-er for PTR-oppslag (med tak)."""
    hosts = []
    for t in targets:
        try:
            net = ipaddress.ip_network(t, strict=False)
            if net.num_addresses == 1:
                hosts.append(str(net.network_address))
            else:
                for ip in net.hosts():
                    hosts.append(str(ip))
                    if len(hosts) >= cap:
                        return hosts
        except ValueError:
            hosts.append(t)  # hostnavn
        if len(hosts) >= cap:
            break
    return hosts


def binary_available(name):
    return shutil.which(name) is not None


def run_job(job_id, scope_text, module_keys, iface="eth0", resolver="",
            domains=None):
    """Startes i egen tråd fra Flask."""
    domains = domains or []
    workdir = os.path.abspath(f"runs/job_{job_id}")
    os.makedirs(workdir, exist_ok=True)

    targets, bad = parse_scope(scope_text)
    if not targets:
        db.set_job_status(job_id, "failed", "finished")
        return

    scope_file = os.path.join(workdir, "scope.txt")
    with open(scope_file, "w") as f:
        f.write("\n".join(targets) + "\n")
    # whitelist.txt for zmap (samme innhold)
    with open(os.path.join(workdir, "whitelist.txt"), "w") as f:
        f.write("\n".join(targets) + "\n")

    hosts_file = os.path.join(workdir, "hosts.txt")   # fylles av http-fase ved behov
    if not os.path.exists(hosts_file):
        with open(hosts_file, "w") as f:
            f.write("\n".join(targets) + "\n")

    ctx = ScanContext(
        targets=targets, scope_file=scope_file, hosts_file=hosts_file,
        workdir=workdir, iface=iface, resolver=resolver, domains=domains,
        extra={"hosts": expand_hosts(targets)},
    )

    db.set_job_status(job_id, "running", "started")

    try:
        for key in module_keys:
            mod = MODULES.get(key)
            if not mod:
                continue
            if not binary_available(mod.binary):
                cid = db.add_command(job_id, key, f"{mod.binary} mangler", [mod.binary])
                db.update_command(cid, status="skipped",
                                  stderr_tail=f"Binær '{mod.binary}' ikke funnet på PATH.")
                continue
            for label, argv in mod.build(ctx):
                cid = db.add_command(job_id, key, label, argv)
                _execute(job_id, cid, mod, label, argv, workdir)
        db.set_job_status(job_id, "done", "finished")
    except Exception as e:  # noqa
        db.update_command(
            db.add_command(job_id, "engine", "feil", []),
            status="error", stderr_tail=str(e)[:MAX_OUTPUT])
        db.set_job_status(job_id, "failed", "finished")


def _execute(job_id, cid, mod, label, argv, workdir):
    db.update_command(cid, status="running", started=time.time())
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, timeout=DEFAULT_TIMEOUT,
            cwd=workdir, check=False,
        )
        out, err, rc = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired:
        db.update_command(cid, status="timeout", finished=time.time(),
                          stderr_tail="Timeout.")
        return
    except FileNotFoundError:
        db.update_command(cid, status="error", finished=time.time(),
                          stderr_tail=f"{argv[0]} ikke funnet.")
        return

    summary = parsers.summarize(mod.parser, label, out, workdir)
    _store_findings(job_id, mod, summary)

    db.update_command(
        cid,
        status="done" if rc == 0 else "nonzero",
        rc=rc, finished=time.time(),
        stdout_tail=out[-MAX_OUTPUT:],
        stderr_tail=err[-MAX_OUTPUT:],
        summary=json.dumps(summary)[:MAX_OUTPUT],
    )


def _store_findings(job_id, mod, summary):
    t = summary.get("type")
    if t == "nmap":
        for h in summary["hosts"]:
            if not h["ports"]:
                db.add_finding(job_id, "host", ip=h["ip"], hostname=h["hostname"])
            for p in h["ports"]:
                svc = p["service"]
                if p["product"]:
                    svc = f"{svc} ({p['product']} {p['version']})".strip()
                db.add_finding(job_id, "port", ip=h["ip"], hostname=h["hostname"],
                               port=p["port"], proto=p["proto"], service=svc)
    elif t == "ptr":
        r = summary.get("result")
        if r:
            db.add_finding(job_id, "dns", ip=r["ip"], hostname=", ".join(r["names"]))
    elif t == "httpx":
        for row in summary["rows"]:
            db.add_finding(
                job_id, "http",
                ip=row.get("host", ""),
                hostname=row.get("url", ""),
                detail=f"{row.get('status_code','')} {row.get('title','')} "
                       f"{','.join(row.get('tech', []) or [])}".strip())
    elif t == "zmap":
        for ip in summary["ips"]:
            db.add_finding(job_id, "host", ip=ip)
