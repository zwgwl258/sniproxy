"""Real TLS + DNS: manual group primary outside fallback pool, failover,
three recovery checks, exact regex routing and existing connection survival."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
from panel import native_pattern, rule_groups


class DNS:
    def __init__(self, address, answer):
        self.answer = answer
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind((address, 53))
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                packet, peer = self.socket.recvfrom(4096)
                end = 12
                while packet[end]:
                    end += packet[end] + 1
                end += 5
                answer = self.answer
                response = packet[:2] + struct.pack("!5H", 0x8180 if answer else 0x8183,
                                                  1, int(bool(answer)), 0, 0) + packet[12:end]
                if answer:
                    response += struct.pack("!3HIH", 0xC00C, 1, 1, 0, 4) + socket.inet_aton(answer)
                self.socket.sendto(response, peer)
            except OSError:
                return


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        # Do TLS handshakes in the per-request worker, not accept(): otherwise
        # an interrupted synthetic probe can block the fixture's shutdown.
        self.request.settimeout(5)
        self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        self.request.settimeout(None)
        super().setup()

    def do_GET(self):
        body = self.server.server_address[0].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def read_reply(stream):
    assert stream.readline().startswith(b"HTTP/1.1 200")
    size = 0
    while True:
        line = stream.readline()
        if line == b"\r\n":
            break
        assert line, "Unexpected connection close"
        if line.lower().startswith(b"content-length:"):
            size = int(line.split(b":")[1])
    return stream.read(size).decode()


def main(binary):
    binary = str(Path(binary).resolve())
    runtime = Path("/run/sniproxy-dns-runtime")
    assert not runtime.exists(), "Refusing to overwrite an existing runtime policy"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        key, cert = root / "key.pem", root / "cert.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=route.test", "-addext", "subjectAltName=DNS:*.route.test,DNS:route.test",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        servers = []
        for address in ("127.0.0.10", "127.0.0.11"):
            server = ThreadingHTTPServer((address, 443), Handler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.tls = context
            threading.Thread(target=server.serve_forever, daemon=True).start()
            servers.append(server)
        primary = DNS("127.0.0.63", "127.0.0.10")
        fallback = DNS("127.0.0.60", "127.0.0.11")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        config = root / "proxy.conf"
        config.write_text(f"""user root
resolver {{
    mode ipv4_only
}}
resolver {{
    client fallback
    nameserver 127.0.0.60
    mode ipv4_only
}}
resolver {{
    client 127.0.0.1
    nameserver 127.0.0.62
    mode ipv4_only
}}
listener 127.0.0.1:{port} {{
    proto tls
}}
table {{
    ^sub-[0-9]+[.]route[.]test$ *:443
    ^api-[0-9]+[.]route[.]test$ *:443
}}
""")
        policy_config = root / "policy.conf"
        policy_config.write_text(config.read_text().replace("*:443", "*"))
        definition = rule_groups(policy_config.read_text())[0]
        (root / "group-dns.json").write_text(json.dumps({p: "127.0.0.63" for p in definition["patterns"]}))
        events = root / "events.sock"
        env = dict(os.environ, SNIPROXY_RULE_GROUPS="1", SNIPROXY_HEALTH_SOCKET=str(events),
                   CURL_CA_BUNDLE=str(cert))
        client_tls = ssl.create_default_context(cafile=str(cert))

        def connect(host="sub-1.route.test"):
            return client_tls.wrap_socket(socket.create_connection(("127.0.0.1", port), 3), server_hostname=host)

        def request(host="sub-1.route.test"):
            with connect(host) as sock:
                sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                with sock.makefile("rb") as stream:
                    return read_reply(stream)

        def wait_preferred(ip, timeout=45):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if runtime.exists():
                    report = json.loads(runtime.read_text().rsplit("\n", 1)[1])
                    group = report.get("groups", {}).get(definition["key"], {})
                    if group.get("preferred") == ip:
                        return group
                time.sleep(.2)
            raise AssertionError(f"Did not switch to {ip}: {runtime.read_text() if runtime.exists() else 'no file'}")

        harness = """
import importlib.util, sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).parent))
s=importlib.util.spec_from_file_location('health',sys.argv[1]);h=importlib.util.module_from_spec(s);s.loader.exec_module(h)
import panel
panel.ROOT=Path(sys.argv[2]);h.CONFIG=panel.ROOT/'policy.conf'
h.STATE=panel.ROOT/'state.json';h.SOCKET=panel.ROOT/'events.sock';h.benchmark.REPORT=panel.ROOT/'report'
h.benchmark.BINARY=sys.argv[4];h.subprocess.check_output=lambda *a,**kw:sys.argv[3].encode()
h.HEALTH_INTERVAL=1;h.PRIMARY_INTERVAL=1;h.FALLBACK_INTERVAL=2
h.main()
"""
        try:
            with subprocess.Popen([binary, "-f", "-c", str(config)], env=env) as proxy:
                with subprocess.Popen([sys.executable, "-B", "-c", harness,
                                       str(Path(__file__).resolve().parents[1] / "deploy/dns-health.py"),
                                       str(root), str(proxy.pid), binary], env=env) as monitor:
                    try:
                        wait_preferred("127.0.0.63")
                        time.sleep(1.1)
                        assert request() == "127.0.0.10"
                        assert request("api-1.route.test") == "127.0.0.10"
                        keep = connect()
                        stream = keep.makefile("rb")
                        keep.sendall(b"GET / HTTP/1.1\r\nHost: sub-1.route.test\r\n\r\n")
                        assert read_reply(stream) == "127.0.0.10"
                        primary.answer = None
                        wait_preferred("127.0.0.60")
                        time.sleep(1.1)
                        assert request() == "127.0.0.11"
                        assert request("api-1.route.test") == "127.0.0.11"
                        keep.sendall(b"GET / HTTP/1.1\r\nHost: sub-1.route.test\r\n\r\n")
                        assert read_reply(stream) == "127.0.0.10"
                        primary.answer = "127.0.0.10"
                        wait_preferred("127.0.0.63")
                        time.sleep(1.1)
                        assert request() == "127.0.0.10" and request("api-1.route.test") == "127.0.0.10"
                        assert proxy.poll() is None and monitor.poll() is None
                        stream.close(); keep.close()
                        print("PASS: real TLS primary outside pool, complex-rule whole-group failover and auto-failback, same PID and existing connection")
                    finally:
                        monitor.terminate(); monitor.wait(timeout=5)
                        proxy.terminate(); proxy.wait(timeout=5)
            # A standalone assigned group also works with NO fallback resolver.
            body = config.read_text()
            start = body.index("resolver {\n    client fallback")
            end = body.index("}\n", start) + 2
            config.write_text(body[:start] + body[end:])
            runtime.write_text("".join("@" + p.encode().hex() + " 127.0.0.63 !\n" for p in definition["patterns"]) + "\n{}")
            with subprocess.Popen([binary, "-f", "-c", str(config)], env=env) as proxy:
                try:
                    time.sleep(.5)
                    assert request() == "127.0.0.10"
                    print("PASS: assigned group DNS works without any global fallback")
                finally:
                    proxy.terminate(); proxy.wait(timeout=5)
            # A candidate probe can have the same exact regex as production.
            # Production's dead primary must not override that probe's own DNS.
            primary.answer = None
            pattern = "^sub-1[.]route[.]test$"
            runtime.write_text("@" + pattern.encode().hex() + " 127.0.0.63 !\n\n{}")
            probe_script = """
import importlib.util,sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1]).parent))
s=importlib.util.spec_from_file_location('benchmark',sys.argv[1]);b=importlib.util.module_from_spec(s);s.loader.exec_module(b)
b.BINARY=sys.argv[2]
r=b.measure('127.0.0.60',['sub-1.route.test'])
assert r['addresses']==[['127.0.0.11']] and r['proxy'][0] is not None,r
print('PASS: candidate probe ignores an overlapping production route and tests its own DNS')
"""
            subprocess.run([sys.executable, "-B", "-c", probe_script,
                            str(Path(__file__).resolve().parents[1] / "deploy/dns-benchmark.py"),
                            binary], env=env, check=True, timeout=20)
        finally:
            runtime.unlink(missing_ok=True)
            primary.socket.close(); fallback.socket.close()
            for server in servers:
                server.shutdown(); server.server_close()


if __name__ == "__main__":
    main(sys.argv[1])
