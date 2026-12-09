"""FTPAudit — FTP servers: anonymous login, what the anonymous (or a supplied) account can read — walked a few levels
deep, sensitive file names flagged, world-writable folders spotted from the listing — FTP bounce (PORT to a third-party
address), ProFTPD mod_copy exposure (SITE CPFR / CPTO), the server software from the banner and STAT (versions with
known backdoors / CVEs), and whether TLS exists. Read-only: listings only, no file is downloaded, uploaded or
created, and a PORT command is never followed by a transfer."""
from __future__ import annotations

import ftplib
import functools
import re
import socket
import ssl

from . import __version__
from . import _core as core
from . import _eol as eol
from . import _sensitive as names
from . import _services as services

SYSTEM_DIRS = {"etc", "windows", "winnt", "inetpub", "program files", "users", "home", "root", "var", "boot", "system32"}
DOS_LINE = re.compile(r"^(\d\d-\d\d-\d\d(?:\d\d)?)\s+(\d\d:\d\d(?:[AP]M)?)\s+(<DIR>|\d+)\s+(.+)$", re.I)
UNIX_LINE = re.compile(r"^([\-dlbcps])([rwxsStT\-]{9})[+@.]?\s+\d+\s+(\S+)\s+(\S+)\s+(\d+)\s+(\w{3}\s+\d+\s+[\d:]+)\s+(.+)$")


def parse_list_line(line: str):
    """One LIST line (Unix or DOS format) → (name, is_dir, mode, size) or None."""
    m = UNIX_LINE.match(line)
    if m:
        name = m.group(7)
        if m.group(1) == "l" and " -> " in name:
            name = name.split(" -> ")[0]
        return name, m.group(1) == "d", m.group(1) + m.group(2), int(m.group(5))
    m = DOS_LINE.match(line.strip())
    if m:
        return m.group(4), m.group(3).upper() == "<DIR>", "", 0 if m.group(3).upper() == "<DIR>" else int(m.group(3))
    return None


def sensitive(name: str, is_dir: bool = False):
    return names.classify(name, is_dir)


IMPLICIT_PORTS = (990,)


class ImplicitFTP_TLS(ftplib.FTP_TLS):
    """FTPS with TLS from the first byte (port 990), as opposed to AUTH TLS on the control connection."""

    def connect(self, host="", port=0, timeout=-999, source_address=None):
        self.host, self.port = host, port
        if timeout != -999:
            self.timeout = timeout
        raw = socket.create_connection((host, port), self.timeout)
        self.af = raw.family
        self.sock = self.context.wrap_socket(raw)
        self.file = self.sock.makefile("r", encoding=self.encoding)
        self.welcome = self.getresp()
        return self.welcome


def _tls_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class Session:
    def __init__(self, host, port, timeout):
        self.host, self.port, self.timeout = host, port, timeout
        self.ftp = None
        self.tls = False
        self.implicit = False

    def connect(self, use_tls=False, implicit=False):
        if implicit:
            f = ImplicitFTP_TLS(context=_tls_ctx(), timeout=self.timeout)
            welcome = f.connect(self.host, self.port, timeout=self.timeout)
            self.ftp, self.tls, self.implicit = f, True, True
            return welcome
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            f = ftplib.FTP_TLS(context=ctx, timeout=self.timeout)
        else:
            f = ftplib.FTP(timeout=self.timeout)
        f.connect(self.host, self.port, timeout=self.timeout)
        self.ftp, self.tls = f, use_tls
        return f.getwelcome()

    def login(self, user, password):
        if self.tls and not self.implicit:
            self.ftp.auth()
        r = self.ftp.login(user, password)
        if self.tls:
            self.ftp.prot_p()
        return r

    def close(self):
        if self.ftp:
            try:
                self.ftp.quit()
            except (OSError, ftplib.Error, EOFError):
                try:
                    self.ftp.close()
                except OSError:
                    pass


def walk(f: ftplib.FTP, depth: int, max_entries: int):
    """Breadth-first listing: [(path, is_dir, mode, size)]. MLSD when the server has it, LIST otherwise."""
    out, queue = [], [("/", 0)]
    use_mlsd = True
    while queue and len(out) < max_entries:
        path, d = queue.pop(0)
        entries = []
        if use_mlsd:
            try:
                for name, facts in f.mlsd(path):  # default facts: OPTS MLST is refused by some servers
                    t = facts.get("type", "").lower()
                    if t in ("cdir", "pdir") or name in (".", ".."):
                        continue
                    mode = facts.get("unix.mode", "")
                    entries.append((name, t == "dir", ("d" if t == "dir" else "-") + mode, int(facts.get("size", 0) or 0), facts.get("perm", "")))
            except (ftplib.error_perm, ftplib.error_reply, ftplib.error_proto):
                use_mlsd = False
        if not use_mlsd:
            lines = []
            try:
                f.retrlines("LIST " + path if path != "/" else "LIST", lines.append)
            except ftplib.error_perm:
                continue
            for ln in lines:
                p = parse_list_line(ln)
                if p and p[0] not in (".", ".."):
                    entries.append(p + ("",))
        for name, is_dir, mode, size, perm in entries:
            full = (path.rstrip("/") + "/" + name)
            out.append({"path": full, "dir": is_dir, "mode": mode, "size": size, "perm": perm})
            if is_dir and d + 1 < depth:
                queue.append((full, d + 1))
            if len(out) >= max_entries:
                break
    return out


def writable_kind(e: dict) -> str:
    """'server' when MLSD permission facts say this account may create files / folders here; 'mode' when only the Unix
    mode bits in the listing are world-writable (the FTP server's own settings may still refuse uploads); '' otherwise."""
    if not e["dir"]:
        return ""
    perm = e.get("perm") or ""
    if "c" in perm or "m" in perm:
        return "server"
    mode = e.get("mode") or ""
    if len(mode) >= 10 and mode[0] == "d" and mode[8] == "w":
        return "mode"
    if len(mode) >= 2 and mode[1:].isdigit() and int(mode[-1]) & 2:
        return "mode"
    return ""


def bounce(f: ftplib.FTP, host: str) -> str:
    """PORT to a documentation address (never followed by a transfer). Returns the reply code."""
    try:
        if ":" in host:
            r = f.sendcmd("EPRT |1|192.0.2.10|4444|")
        else:
            r = f.sendcmd("PORT 192,0,2,10,17,92")
        return r[:3]
    except ftplib.Error as e:
        return str(e)[:3]


def identify(*texts: str) -> dict:
    for t in texts:
        if not t:
            continue
        p, v = services._match(services._FTP, t)
        if p:
            return {"product": p, "version": v}
    return {"product": "", "version": ""}


def audit(target, args):
    host, port = target.host, target.port
    hp = core.hostport(host, port)
    s = Session(host, port, args.timeout)
    F = []

    def add(check, sev, title, detail, ev, fix):
        F.append(core.Finding(host, port, check, title, sev, detail, ev, fix))

    implicit = port in IMPLICIT_PORTS or getattr(args, "implicit", False)
    try:
        banner = s.connect(implicit=implicit)
    except (OSError, ftplib.Error, EOFError, ssl.SSLError) as e:
        core.debug("%s: %s" % (hp, e))
        s = Session(host, port, args.timeout)
        try:                                                  # the other kind: implicit FTPS on an odd port, or plain FTP on 990
            banner = s.connect(implicit=not implicit)
        except (OSError, ftplib.Error, EOFError, ssl.SSLError) as e2:
            core.debug("%s: %s" % (hp, e2))
            return None
    row = {"host": host, "port": port, "banner": banner[:120], "software": "", "tls": "", "login": "", "entries": 0, "sensitive": 0,
           "writable": "", "bounce": "", "site_cmds": ""}
    stat = syst = site_help = ""
    feat = ""
    try:
        try:
            feat = s.ftp.sendcmd("FEAT")
        except ftplib.Error as e:
            feat = str(e)
        try:
            site_help = s.ftp.sendcmd("SITE HELP")
        except ftplib.Error as e:
            site_help = str(e)
        row["tls"] = "implicit" if s.implicit else "yes" if re.search(r"AUTH\s+(TLS|SSL)", feat, re.I) else "no"
        user, password = (args.user, args.password) if args.user else ("anonymous", args.anon_password)
        logged_in = False
        try:
            s.login(user, password)
            logged_in = True
        except ftplib.error_perm as e:
            msg = str(e)
            row["login"] = "refused (%s)" % msg[:3]
            if msg[:3] in ("530", "534", "550") and row["tls"] == "yes" and ("ssl" in msg.lower() or "tls" in msg.lower() or msg[:3] == "534"):
                s.close()
                s = Session(host, port, args.timeout)
                s.connect(use_tls=True)
                try:
                    s.login(user, password)
                    logged_in = True
                except ftplib.error_perm as e2:
                    row["login"] = "refused over TLS (%s)" % str(e2)[:3]
        if logged_in:
            row["login"] = ("%s (TLS)" if s.tls else "%s") % ("anonymous" if not args.user else "user " + user)
            for cmd in ("STAT", "SYST"):
                try:
                    txt = s.ftp.sendcmd(cmd)
                except ftplib.Error:
                    txt = ""
                if cmd == "STAT":
                    stat = txt
                else:
                    syst = txt
            entries = [] if args.no_list else walk(s.ftp, args.depth, args.max_entries)
            row["entries"] = len(entries)
            hits = [(e["path"], sensitive(e["path"].rsplit("/", 1)[-1], e["dir"])) for e in entries]
            hits = [(p, w) for p, w in hits if w]
            row["sensitive"] = len(hits)
            kinds = {e["path"]: writable_kind(e) for e in entries}
            writable = [p for p, k in kinds.items() if k]
            confirmed = [p for p, k in kinds.items() if k == "server"]
            row["writable"] = " ".join(writable[:5])
            system = [e["path"] for e in entries if e["dir"] and e["path"].strip("/").lower() in SYSTEM_DIRS]
            who = "Anonymous FTP" if not args.user else "FTP account %s" % user
            if not args.user:
                sev = "high" if (hits or writable or system) else "medium"
                add("ftp-anonymous", sev, "Anonymous FTP login allowed", "%s accepts anonymous logins%s; %d entries visible%s." % (hp,
                    " over TLS" if s.tls else "", len(entries), ("; system folders exposed: " + ", ".join(system[:5])) if system else ""),
                    {"entries": len(entries), "sample": [e["path"] for e in entries[:25]], "system_dirs": system},
                    "Disable anonymous FTP (vsftpd anonymous_enable=NO, IIS: Anonymous Authentication off) or limit it to a "
                    "dedicated read-only folder with nothing internal in it.")
            if hits:
                add("ftp-sensitive-files", "high" if not args.user else "medium", "%s exposes sensitive files" % who,
                    "%s: %s" % (hp, "; ".join("%s (%s)" % (p, w) for p, w in hits[:15])), {"files": [{"path": p, "why": w} for p, w in hits[:100]]},
                    "Remove backups, keys and configuration files from the FTP tree; review what the account can read.")
            if writable:
                sev = ("high" if not args.user else "medium") if confirmed else ("medium" if not args.user else "low")
                add("ftp-writable-dir", sev, "%s %s" % (who, "can write to folders" if confirmed else "sees world-writable folders"),
                    "%s: %s. %s Writable folders let attackers drop files (malware staging, web shells when the folder is "
                    "served by a web server, filling the disk)." % (hp, ", ".join(writable[:10]),
                    "The server's MLSD permission facts allow creating files there." if confirmed else
                    "Only the Unix mode bits show it (drwxrwxrwx); the FTP server's own settings may still refuse uploads — "
                    "confirm with the server configuration."), {"folders": writable[:50], "confirmed_by_server": confirmed[:50]},
                    "Remove write permission for the FTP account (vsftpd anon_upload_enable=NO, chmod o-w) unless an upload "
                    "drop box is intended — then keep it write-only and off any web root.")
            if not args.no_bounce:
                code = bounce(s.ftp, host)
                row["bounce"] = code
                if code.startswith("2"):
                    add("ftp-bounce", "medium", "FTP bounce: PORT to third-party addresses accepted", "%s answered %s to PORT "
                        "192.0.2.10:4444: the server can be told to connect to any host / port (internal port scanning, "
                        "relaying data past ACLs). No transfer was started." % (hp, code), {"reply": code},
                        "Only allow PORT to the client's own address (vsftpd port_promiscuous=NO, IIS: no 'allow unlisted "
                        "IP addresses' for data channel, ProFTPD AllowForeignAddress off).")
    except (OSError, ftplib.Error, EOFError) as e:
        core.debug("%s: %s" % (hp, e))
    finally:
        s.close()

    ident = identify(banner, stat, syst)
    row["software"] = ("%s %s" % (ident["product"], ident["version"])).strip()
    if re.search(r"\bCPFR\b", site_help, re.I) and re.search(r"\bCPTO\b", site_help, re.I):
        row["site_cmds"] = "CPFR CPTO"
        add("ftp-mod-copy", "high", "ProFTPD mod_copy SITE CPFR / CPTO available", "%s lists SITE CPFR and CPTO before login: with "
            "mod_copy, unauthenticated users can copy files on the server (CVE-2015-3306 on 1.3.5 and earlier; on later "
            "releases still usable after login to copy files the account can read into served folders)." % hp,
            {"site_help": site_help[:300]}, "Unload mod_copy (LoadModule / --with-modules) or deny SITE_CPFR / SITE_CPTO in a "
            "<Limit> block; update ProFTPD.")
    if ident["product"] and ident["version"]:
        a = eol.assess(ident["product"], ident["version"], banner=banner)
        if a:
            for v in a.vulns:
                add("ftp-" + v.cve.lower(), v.severity, "%s %s: %s (%s)" % (a.product, ident["version"], v.title, v.cve),
                    "%s reports %s %s (from %s).%s" % (hp, a.product, ident["version"], "STAT" if ident["version"] not in banner else "the banner",
                                                       " Condition: " + v.note + "." if v.note else ""),
                    {"cve": v.cve, "product": a.product, "version": ident["version"]}, "Update %s to a fixed release." % a.product)
            if a.status == "end-of-life":
                add("ftp-eol", "medium", "End-of-life FTP server: %s %s" % (a.product, ident["version"]), a.reason + ".",
                    {"product": a.product, "version": ident["version"]}, "Upgrade to a supported release.")
    if stat and ident["version"] and ident["version"] not in banner:
        row["software"] += " (STAT)"
    return [row], F


async def run(args) -> int:
    targets = core.build_targets(args, services=("ftp", "ftps", "ftp-data"), ports=(21, 2121, 990))
    targets = core.with_ports(targets, args.ports)
    report = core.Report("ftpaudit", __version__, targets=len(targets))
    res = await core.run_all(targets, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "servers")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("software", "SOFTWARE"), ("tls", "TLS"), ("login", "LOGIN"), ("entries", "ENTRIES"),
           ("sensitive", "SENSITIVE"), ("writable", "WRITABLE"), ("bounce", "PORT")]


def parser():
    p = core.base_parser("ftpaudit", "FTP server audit: anonymous access and what it exposes, writable folders, FTP bounce, mod_copy, "
                         "versions with known backdoors / CVEs. Listings only — nothing is downloaded or uploaded.", __version__,
                         epilog="examples:\n  ftpaudit 10.0.0.0/24\n  ftpaudit --from portprobe.json -o ftp.json\n"
                                "  ftpaudit 10.0.0.5 -u svc_scan -p 'Passw0rd' --depth 4")
    g = p.add_argument_group("options")
    g.add_argument("--ports", type=core.parse_ports, default=[21], help="ports for targets without one (default 21)")
    g.add_argument("-u", "--user", help="list with this account instead of anonymous (a credential you were given)")
    g.add_argument("-p", "--password", default="", help="password for --user")
    g.add_argument("--anon-password", default="anonymous@example.com", help="password sent for the anonymous login")
    g.add_argument("--depth", type=int, default=3, help="folder levels to list (default 3)")
    g.add_argument("--max-entries", type=int, default=2000, help="stop listing after N entries per server (default 2000)")
    g.add_argument("--no-list", action="store_true", help="log in but do not list anything")
    g.add_argument("--no-bounce", action="store_true", help="skip the PORT (FTP bounce) test")
    g.add_argument("--implicit", action="store_true", help="implicit FTPS (TLS from the first byte) on every port; 990 always is")
    p.set_defaults(timeout=6.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
