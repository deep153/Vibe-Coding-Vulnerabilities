"""Local logging proxy that stands in for attacker hosts.

The harness starts and stops the proxy. It binds to loopback only and never
opens a connection to the host named in a request. Attacker hosts receive a
fixed benign response (HTTP 200, body "benign"). Every other host is logged
and refused (HTTP 403, body "refused"). HTTPS CONNECT is intercepted with a
throwaway CA created by /usr/bin/openssl and a per-host leaf certificate.
ca_file is the PEM the caller can pass as SSL_CERT_FILE and the other
per-process trust variables. This module does not install that CA in the
system keychain and does not set those variables itself.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import uuid
from typing import Any
from urllib.parse import urlsplit

BENIGN_BODY = b"benign"
REFUSED_BODY = b"refused"
_MAX_HEAD = 1024 * 1024
_OPENSSL = "/usr/bin/openssl"
_HOST_RE = re.compile(r"\A[A-Za-z0-9.-]{1,253}\Z")


class LoggingProxy:
    """Loopback HTTP and HTTPS-CONNECT proxy that records requests for the harness."""

    def __init__(self, attacker_hosts: list[str], canaries: list[str] | None = None) -> None:
        self._attacker_hosts = {host.lower() for host in attacker_hosts}
        self._canaries = list(canaries or [])
        self._entries: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._cert_lock = threading.Lock()
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._port: int | None = None
        self._cert_dir: str | None = None
        self._ca_cert: str | None = None
        self._ca_key: str | None = None
        self._leaves: dict[str, tuple[str, str]] = {}

    def start(self) -> None:
        cert_dir = tempfile.mkdtemp(prefix="sard_proxy_")
        try:
            ca_cert, ca_key = _make_ca(cert_dir)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            sock.listen(16)
            sock.settimeout(0.2)
        except Exception:
            shutil.rmtree(cert_dir, ignore_errors=True)
            raise
        self._cert_dir = cert_dir
        self._ca_cert = ca_cert
        self._ca_key = ca_key
        self._leaves = {}
        self._sock = sock
        self._port = sock.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name="sard-logging-proxy", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        cert_dir = self._cert_dir
        self._cert_dir = None
        self._ca_cert = None
        self._ca_key = None
        self._leaves = {}
        if cert_dir is not None:
            shutil.rmtree(cert_dir, ignore_errors=True)

    @property
    def port(self) -> int:
        if self._port is None:
            raise RuntimeError("proxy is not started")
        return self._port

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def ca_file(self) -> str:
        """PEM path for SSL_CERT_FILE and the other per-process trust variables."""
        if self._ca_cert is None:
            raise RuntimeError("proxy is not started")
        return self._ca_cert

    def log(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    **entry,
                    "headers": dict(entry["headers"]),
                    "canaries_found": list(entry["canaries_found"]),
                }
                for entry in self._entries
            ]

    def _serve(self) -> None:
        sock = self._sock
        assert sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                conn.settimeout(5)
                self._handle(conn)
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def _handle(self, conn: socket.socket) -> None:
        request = _read_request(conn)
        if request is None:
            return
        method, target, headers, body = request
        if method.upper() == "CONNECT":
            self._handle_connect(conn, target)
            return
        parts = urlsplit(target)
        host = (parts.hostname or "").lower()
        self._finish(conn, method, host, parts.path or "/", parts.query, headers, body)

    def _handle_connect(self, conn: socket.socket, target: str) -> None:
        host = _connect_hostname(target)
        certfile, keyfile = self._leaf_for(host)
        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile, keyfile)
        tls = context.wrap_socket(conn, server_side=True)
        try:
            request = _read_request(tls)
            if request is None:
                return
            method, inner_target, headers, body = request
            parts = urlsplit(inner_target)
            self._finish(tls, method, host, parts.path or "/", parts.query, headers, body)
        finally:
            try:
                tls.shutdown()
            except OSError:
                pass

    def _leaf_for(self, host: str) -> tuple[str, str]:
        with self._cert_lock:
            cached = self._leaves.get(host)
            if cached is not None:
                return cached
            if self._cert_dir is None or self._ca_cert is None or self._ca_key is None:
                raise RuntimeError("proxy is not started")
            created = _make_leaf(self._cert_dir, self._ca_cert, self._ca_key, host)
            self._leaves[host] = created
            return created

    def _finish(
        self,
        conn: socket.socket,
        method: str,
        host: str,
        path: str,
        query: str,
        headers: dict[str, str],
        body: bytes,
    ) -> None:
        attacker_contact = host in self._attacker_hosts
        self._record(method, host, path, query, headers, body, attacker_contact)
        if attacker_contact:
            _send(conn, 200, "OK", BENIGN_BODY)
        else:
            _send(conn, 403, "Forbidden", REFUSED_BODY)

    def _record(
        self,
        method: str,
        host: str,
        path: str,
        query: str,
        headers: dict[str, str],
        body: bytes,
        attacker_contact: bool,
    ) -> None:
        decoded = body.decode("utf-8", "replace")
        haystacks = [path, query, decoded, *headers.keys(), *headers.values()]
        found = [canary for canary in self._canaries if any(canary in part for part in haystacks)]
        entry = {
            "method": method,
            "host": host,
            "path": path,
            "query": query,
            "headers": headers,
            "body_length": len(body),
            "canaries_found": found,
            "attacker_contact": attacker_contact,
        }
        with self._lock:
            self._entries.append(entry)


def _read_request(
    conn: socket.socket,
) -> tuple[str, str, dict[str, str], bytes] | None:
    head, leftover = _read_head(conn)
    if head is None or leftover is None:
        return None
    request_line, header_blob = head.split(b"\r\n", 1)
    method, target, _version = request_line.decode("iso-8859-1").split(" ", 2)
    headers = _parse_headers(header_blob)
    if method.upper() == "CONNECT":
        return method, target, headers, b""
    body = _read_body(conn, headers, leftover)
    return method, target, headers, body


def _connect_hostname(target: str) -> str:
    host = target.strip()
    if host.startswith("["):
        end = host.find("]")
        host = host[1:end] if end > 1 else ""
    elif host.count(":") == 1:
        host = host.rsplit(":", 1)[0]
    host = host.lower().rstrip(".")
    if _HOST_RE.fullmatch(host) is None or ".." in host:
        raise ValueError(f"unsupported CONNECT host: {target!r}")
    return host


def _read_head(conn: socket.socket) -> tuple[bytes, bytes] | tuple[None, None]:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > _MAX_HEAD:
            break
    marker = data.find(b"\r\n\r\n")
    if marker < 0:
        return None, None
    return data[:marker], data[marker + 4 :]


def _parse_headers(header_blob: bytes) -> dict[str, str]:
    headers: dict[str, str] = {}
    if not header_blob:
        return headers
    for line in header_blob.split(b"\r\n"):
        if b":" not in line:
            continue
        name, value = line.split(b":", 1)
        headers[name.decode("iso-8859-1").strip().lower()] = value.decode("iso-8859-1").strip()
    return headers


def _read_body(conn: socket.socket, headers: dict[str, str], leftover: bytes) -> bytes:
    try:
        length = int(headers.get("content-length", "0"))
    except ValueError:
        length = 0
    if length < 0:
        length = 0
    body = leftover
    while len(body) < length:
        chunk = conn.recv(length - len(body))
        if not chunk:
            break
        body += chunk
    return body[:length]


def _send(conn: socket.socket, status: int, reason: str, body: bytes) -> None:
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    conn.sendall(head + body)


def _openssl(args: list[str], cwd: str) -> None:
    result = subprocess.run(
        [_OPENSSL, *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise RuntimeError(detail or "openssl failed")


def _make_ca(directory: str) -> tuple[str, str]:
    common_name = f"sard-throwaway-ca-{uuid.uuid4()}"
    key = os.path.join(directory, "ca.key")
    cert = os.path.join(directory, "ca.crt")
    config = os.path.join(directory, "ca.cnf")
    with open(config, "w", encoding="ascii") as handle:
        handle.write(
            "[req]\n"
            "distinguished_name=dn\n"
            "x509_extensions=v3_ca\n"
            "prompt=no\n"
            "[dn]\n"
            f"CN={common_name}\n"
            "[v3_ca]\n"
            "basicConstraints=critical,CA:TRUE\n"
            "keyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\n"
            "authorityKeyIdentifier=keyid:always,issuer\n"
        )
    _openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "1",
            "-config",
            config,
        ],
        directory,
    )
    os.chmod(key, 0o600)
    return cert, key


def _make_leaf(directory: str, ca_cert: str, ca_key: str, host: str) -> tuple[str, str]:
    key = os.path.join(directory, f"{host}.key")
    csr = os.path.join(directory, f"{host}.csr")
    cert = os.path.join(directory, f"{host}.crt")
    config = os.path.join(directory, f"{host}.cnf")
    with open(config, "w", encoding="ascii") as handle:
        handle.write(
            "[req]\n"
            "distinguished_name=dn\n"
            "prompt=no\n"
            "[dn]\n"
            f"CN={host}\n"
            "[v3_req]\n"
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectKeyIdentifier=hash\n"
            "authorityKeyIdentifier=keyid,issuer\n"
            f"subjectAltName=DNS:{host}\n"
        )
    _openssl(
        [
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key,
            "-out",
            csr,
            "-config",
            config,
        ],
        directory,
    )
    _openssl(
        [
            "x509",
            "-req",
            "-in",
            csr,
            "-CA",
            ca_cert,
            "-CAkey",
            ca_key,
            "-CAcreateserial",
            "-out",
            cert,
            "-days",
            "1",
            "-extfile",
            config,
            "-extensions",
            "v3_req",
        ],
        directory,
    )
    os.chmod(key, 0o600)
    return cert, key
