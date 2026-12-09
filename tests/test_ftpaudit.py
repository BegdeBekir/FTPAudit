import argparse
import socket
import threading

from ftpaudit import _core as core
from ftpaudit import cli

UNIX_TREE = {
    "/": ["drwxr-xr-x    2 0        0            4096 Dec 08 19:05 pub", "drwxrwxrwx    2 0        0            4096 Dec 08 19:05 incoming",
          "-rw-r--r--    1 0        0              12 Dec 08 19:05 welcome.msg"],
    "/pub": ["-rw-r--r--    1 0        0             120 Dec 08 19:05 web.config.bak", "-rw-r--r--    1 0        0             120 Dec 08 19:05 id_rsa",
             "drwxr-xr-x    2 0        0            4096 Dec 08 19:05 deep", "lrwxrwxrwx    1 0        0               4 Dec 08 19:05 latest -> deep"],
    "/pub/deep": ["drwxr-xr-x    2 0        0            4096 Dec 08 19:05 deeper"],
    "/pub/deep/deeper": ["-rw-r--r--    1 0        0              12 Dec 08 19:05 vault.kdbx"],
    "/incoming": [],
}
MLSD_TREE = {
    "/": ["type=cdir;perm=el; .", "type=dir;perm=flcdmpe; upload", "type=dir;perm=el; etc", "type=file;size=10;perm=r; notes.txt"],
    "/upload": [], "/etc": ["type=file;size=900;perm=r; shadow"],
}


class FakeFTP:
    def __init__(self, banner="220 (vsFTPd 3.0.5)", anon=True, tree=None, mlsd=None, feat="211-Features:\r\n PASV\r\n211 End",
                 site_help="214 Help OK", port_reply="500 Illegal PORT command.", stat="211-status\r\n vsFTPd 3.0.5 - secure\r\n211 End",
                 users=None):
        self.banner, self.anon, self.tree, self.mlsd_tree, self.feat = banner, anon, tree or UNIX_TREE, mlsd, feat
        self.site_help, self.port_reply, self.stat, self.users = site_help, port_reply, stat, users or {}
        self.cmds = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.session, args=(c,), daemon=True).start()

    def close(self):
        self.sock.close()

    def session(self, c):
        c.settimeout(5)
        f = c.makefile("rb")
        send = lambda s: c.sendall((s + "\r\n").encode())  # noqa: E731
        send(self.banner)
        user, data_l = None, None
        try:
            for raw in f:
                line = raw.decode().strip()
                self.cmds.append(line)
                cmd, _, arg = line.partition(" ")
                cmd = cmd.upper()
                if cmd == "FEAT":
                    send(self.feat)
                elif cmd == "SITE":
                    send(self.site_help)
                elif cmd == "USER":
                    user = arg
                    send("331 Please specify the password.")
                elif cmd == "PASS":
                    ok = (user in ("anonymous", "ftp") and self.anon) or self.users.get(user) == arg
                    send("230 Login successful." if ok else "530 Login incorrect.")
                elif cmd == "STAT":
                    send(self.stat)
                elif cmd == "SYST":
                    send("215 UNIX Type: L8")
                elif cmd == "TYPE":
                    send("200 ok")
                elif cmd == "PASV":
                    data_l = socket.socket()
                    data_l.bind(("127.0.0.1", 0))
                    data_l.listen(1)
                    p = data_l.getsockname()[1]
                    send("227 Entering Passive Mode (127,0,0,1,%d,%d)." % (p >> 8, p & 255))
                elif cmd in ("LIST", "MLSD"):
                    path = arg or "/"
                    if cmd == "MLSD" and self.mlsd_tree is None:
                        send("500 Unknown command.")
                        continue
                    tree = self.mlsd_tree if cmd == "MLSD" else self.tree
                    if path not in tree:
                        send("550 Failed to open directory.")
                        continue
                    send("150 Here comes the directory listing.")
                    d, _ = data_l.accept()
                    d.sendall("".join(x + "\r\n" for x in tree[path]).encode())
                    d.close()
                    data_l.close()
                    send("226 Directory send OK.")
                elif cmd in ("PORT", "EPRT"):
                    send(self.port_reply)
                elif cmd == "QUIT":
                    send("221 Goodbye.")
                    return
                else:
                    send("500 Unknown command.")
        except OSError:
            pass
        finally:
            c.close()


def args(**kw):
    a = argparse.Namespace(timeout=3.0, user=None, password="", anon_password="anonymous@example.com", depth=3, max_entries=2000,
                           no_list=False, no_bounce=False)
    a.__dict__.update(kw)
    return a


def run(srv, **kw):
    return cli.audit(core.Target("127.0.0.1", srv.port), args(**kw))


def checks(res):
    return {f.check: f for f in res[1]}


def test_parse_list_lines():
    assert cli.parse_list_line("drwxr-xr-x    2 0        0            4096 Dec 08 19:05 pub") == ("pub", True, "drwxr-xr-x", 4096)
    assert cli.parse_list_line("-rw-r--r--    1 ftp      ftp      1234 Jan  1  2020 my file.txt")[0] == "my file.txt"
    assert cli.parse_list_line("lrwxrwxrwx    1 0 0 4 Dec 08 19:05 latest -> deep")[0] == "latest"
    assert cli.parse_list_line("12-08-26  07:05PM       <DIR>          backups") == ("backups", True, "", 0)
    assert cli.parse_list_line("12-08-26  07:05PM                 1234 web.config") == ("web.config", False, "", 1234)
    assert cli.parse_list_line("total 12") is None


def test_sensitive_names():
    assert cli.sensitive("ID_RSA") == "SSH private key"
    assert cli.sensitive("unattend.xml").startswith("Windows")
    assert cli.sensitive("Passwords-2024.xlsx") == "name mentions passwords"
    assert cli.sensitive("report.pdf") is None


def test_writable_kind():
    assert cli.writable_kind({"dir": True, "mode": "drwxrwxrwx", "perm": ""}) == "mode"
    assert cli.writable_kind({"dir": True, "mode": "d0777", "perm": ""}) == "mode"
    assert cli.writable_kind({"dir": True, "mode": "drwxr-xr-x", "perm": "flcdmpe"}) == "server"
    assert cli.writable_kind({"dir": False, "mode": "-rwxrwxrwx", "perm": ""}) == ""


def test_anonymous_unix_listing():
    srv = FakeFTP(banner="220 Welcome to LAB FTP")
    try:
        res = run(srv)
        row, c = res[0][0], checks(res)
        assert row["software"] == "vsftpd 3.0.5 (STAT)" and row["login"] == "anonymous" and row["tls"] == "no"
        assert c["ftp-anonymous"].severity == "high"
        files = {x["path"] for x in c["ftp-sensitive-files"].evidence["files"]}
        assert files == {"/pub/web.config.bak", "/pub/id_rsa"}  # depth 3 stops before /pub/deep/deeper
        assert c["ftp-writable-dir"].severity == "medium" and c["ftp-writable-dir"].evidence["confirmed_by_server"] == []
        assert row["bounce"] == "500" and "ftp-bounce" not in c
        assert not any(x.startswith(("RETR", "STOR", "MKD", "DELE")) for x in srv.cmds)
    finally:
        srv.close()


def test_depth_and_max_entries():
    srv = FakeFTP()
    try:
        deep = checks(run(srv, depth=5))
        assert "/pub/deep/deeper/vault.kdbx" in {x["path"] for x in deep["ftp-sensitive-files"].evidence["files"]}
        assert run(srv, max_entries=2)[0][0]["entries"] == 2
    finally:
        srv.close()


def test_mlsd_permissions_and_system_dirs():
    srv = FakeFTP(feat="211-Features:\r\n MLST type*;size*;perm*;\r\n AUTH TLS\r\n211 End", mlsd=MLSD_TREE)
    try:
        res = run(srv)
        c = checks(res)
        assert c["ftp-writable-dir"].severity == "high" and c["ftp-writable-dir"].evidence["confirmed_by_server"] == ["/upload"]
        assert c["ftp-anonymous"].evidence["system_dirs"] == ["/etc"]
        assert {x["path"] for x in c["ftp-sensitive-files"].evidence["files"]} == {"/etc/shadow"}
        assert res[0][0]["tls"] == "yes"
    finally:
        srv.close()


def test_bounce_accepted():
    srv = FakeFTP(port_reply="200 PORT command successful.")
    try:
        c = checks(run(srv))
        assert c["ftp-bounce"].severity == "medium"
        assert "PORT 192,0,2,10,17,92" in srv.cmds and not any(x.startswith(("LIST 192", "RETR", "NLST")) for x in srv.cmds[srv.cmds.index("PORT 192,0,2,10,17,92"):])
    finally:
        srv.close()


def test_no_anonymous_and_credentialed_listing():
    srv = FakeFTP(anon=False, users={"svc": "pw"})
    try:
        res = run(srv)
        assert res[0][0]["login"].startswith("refused") and "ftp-anonymous" not in checks(res)
        c = checks(run(srv, user="svc", password="pw"))
        assert "ftp-anonymous" not in c and c["ftp-sensitive-files"].severity == "medium"
        assert c["ftp-sensitive-files"].title.startswith("FTP account svc")
    finally:
        srv.close()


def test_vsftpd_backdoor_version_and_mod_copy():
    srv = FakeFTP(banner="220 (vsFTPd 2.3.4)", anon=False, stat="211 End")
    try:
        c = checks(run(srv))
        assert c["ftp-cve-2011-2523"].severity == "critical"
    finally:
        srv.close()
    srv = FakeFTP(banner="220 ProFTPD 1.3.5 Server (Debian)", anon=False, site_help="214-The following SITE commands are recognized\r\n"
                  " CPFR CPTO HELP CHGRP CHMOD\r\n214 Direct comments to root")
    try:
        c = checks(run(srv))
        assert c["ftp-mod-copy"].severity == "high" and "ftp-cve-2015-3306" in c
    finally:
        srv.close()


def test_no_list_and_no_bounce():
    srv = FakeFTP()
    try:
        res = run(srv, no_list=True, no_bounce=True)
        assert res[0][0]["entries"] == 0 and res[0][0]["bounce"] == ""
        assert not any(x.startswith(("PASV", "LIST", "MLSD", "PORT")) for x in srv.cmds)
        assert checks(res)["ftp-anonymous"].severity == "medium"
    finally:
        srv.close()


def test_closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert cli.audit(core.Target("127.0.0.1", port), args(timeout=1)) is None


def test_parser():
    a = cli.parser().parse_args(["10.0.0.1", "-u", "bob", "-p", "x", "--depth", "1"])
    assert a.user == "bob" and a.password == "x" and a.depth == 1 and a.ports == [21]


# -- final pass: implicit FTPS (990) -------------------------------------------------
import os as _os
import shutil as _shutil
import socket as _socket
import ssl as _ssl
import subprocess as _sp
import tempfile as _tf
import threading as _th

import pytest as _pytest


def _cert_ctx():
    exe = _shutil.which("openssl")
    if not exe:
        _pytest.skip("openssl not available to make a throwaway test certificate")
    d = _tf.mkdtemp()
    key, crt = _os.path.join(d, "k.pem"), _os.path.join(d, "c.pem")
    if _sp.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=t"],
               capture_output=True).returncode:
        _pytest.skip("openssl could not make a certificate")
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    return ctx


def test_implicit_ftps():
    ctx = _cert_ctx()
    srv = _socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                t = ctx.wrap_socket(c, server_side=True)
            except (OSError, _ssl.SSLError):
                c.close()
                continue
            f = t.makefile("rb")
            t.sendall(b"220 (vsFTPd 3.0.5)\r\n")
            while True:
                line = f.readline()
                if not line:
                    break
                cmd = line.split()[0].upper() if line.split() else b""
                rep = {b"FEAT": b"211-Features:\r\n PBSZ\r\n PROT\r\n211 End\r\n", b"SITE": b"500 no\r\n", b"USER": b"331 pw\r\n",
                       b"PASS": b"530 Login incorrect.\r\n", b"QUIT": b"221 bye\r\n"}.get(cmd, b"500 ?\r\n")
                t.sendall(rep)
                if cmd == b"QUIT":
                    break
            t.close()
    _th.Thread(target=loop, daemon=True).start()
    port = srv.getsockname()[1]
    res = cli.audit(core.Target("127.0.0.1", port), args(implicit=True))
    row = res[0][0]
    assert row["tls"] == "implicit" and "vsFTPd" in row["banner"] and row["login"].startswith("refused")
    srv.close()
