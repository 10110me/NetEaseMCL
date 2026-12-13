"""Loopback-only TLS proxy tests; no hosts/certificate store changes or real accounts."""
import base64
import hashlib
import http.client
import http.server
import json
import pathlib
import queue
import socket
import ssl
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlsplit

ROOT = pathlib.Path(__file__).resolve().parents[1]
OPENSSL = pathlib.Path("D:/MSYS2/mingw64/bin/openssl.exe")
HOST = "x19obtcore.nie.netease.com"
KEYS = ["MK6mipwmOUedplb6", "OtEylfId6dyhrfdn", "VNbhn5mvUaQaeOo9", "bIEoQGQYjKd02U0J", "fuaJrPwaH2cfXXLP", "LEkdyiroouKQ4XN1", "jM1h27H4UROu427W", "DhReQada7gZybTDk", "ZGXfpSTYUvcdKqdY", "AZwKf7MWZrJpGR5W", "amuvbcHw38TcSyPU", "SI4QotspbjhyFdT0", "VP4dhjKnDGlSJtbB", "UXDZx4KhZywQ2tcn", "NIK73ZNvNqzva4kd", "WeiW7qU766Q1YQZI"]
records = queue.Queue()
failure_arrived = threading.Event()
failure_release = threading.Event()


def decrypt_frame(frame):
    assert len(frame) >= 33 and (len(frame) - 17) % 16 == 0
    proc = subprocess.run([str(OPENSSL), "enc", "-d", "-aes-128-cbc", "-nopad", "-K", KEYS[frame[-1] >> 4].encode().hex(), "-iv", frame[:16].hex()], input=frame[16:-1], capture_output=True, check=True)
    plain = proc.stdout
    last, nonzero = len(plain) - 1, 0
    while last >= 0 and nonzero < 16:
        nonzero += plain[last] != 0
        last -= 1
    assert nonzero == 16
    return plain[:last + 1]


def signature(path, body):
    token_hash = hashlib.md5(b"").hexdigest()
    stream = hashlib.md5((token_hash + body + "0eGsBkhl" + path.rstrip("?")).encode()).hexdigest().encode()
    transformed = bytes((((value << 6) | (stream[(i + 1) % len(stream)] >> 2)) ^ value) & 255 for i, value in enumerate(stream))
    return base64.b64encode(transformed).decode()[:16].replace("+", "m").replace("/", "o") + "1"


def fixture_reply(path, request_body=b""):
    if not path.startswith("/login-otp"):
        return 418, b"unchanged pass-through \x00\xfe" + request_body
    mode = parse_qs(urlsplit(path).query).get("case", [""])[0]
    fixtures = {
        "plain-failure": (200, b'{"code":403,"message":"fixture SMS challenge"}'),
        "encrypted-failure": (200, (ROOT / "build/proxy-response-fixture.bin").read_bytes()),
        "http-failure": (503, b'upstream original unavailable\x00\xff'),
        "success": (200, b'{"code":0,"entity":{"fixture":true}}'),
        "malformed": (200, b'{"code":'),
        "unknown": (200, b'{"status":"unknown"}'),
        "string-code": (200, b'{"code":"403"}'),
        "float-code": (200, b'{"code":403.0}'),
        "boolean-code": (200, b'{"code":true}'),
    }
    return fixtures.get(mode, (201, b'\x00fixture upstream login result\xff'))


class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def receive(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        records.put((self.path, dict(self.headers), body))
        if self.path == "/login-otp?case=plain-failure":
            failure_arrived.set()
            if not failure_release.wait(5):
                raise RuntimeError("test did not release delayed response")
        status, result = fixture_reply(self.path, body)
        self.send_response(status, "Fixture Original")
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("X-Fixture", "original-response")
        self.send_header("Set-Cookie", "fixture=one; HttpOnly")
        self.send_header("Content-Length", str(len(result)))
        self.end_headers()
        self.wfile.write(result)

    do_GET = receive
    do_POST = receive


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run():
    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    port = free_port()
    child = subprocess.Popen([str(ROOT / "build/proxy_integration.exe"), str(port), str(upstream.server_port)], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
    try:
        assert child.stdout.readline().strip() == "READY", child.stderr.read() if child.poll() is not None else "proxy not ready"
        context = ssl.create_default_context(cafile=str(ROOT / "build/proxy-certificate.pem"))

        def command(text):
            child.stdin.write(text + "\n")
            child.stdin.flush()
            return child.stdout.readline().strip()

        def expect_stats(count, wait=False):
            result = command(f"WAIT {count}" if wait else "STATS")
            assert result == f"FAILURES {count} FIRST_IDENTITY 1 SECOND_IDENTITY 1", result

        def request(path, body=b"", chunked=False, method="POST"):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname=HOST) as tls:
                    headers = f"{method} {path} HTTP/1.1\r\nHost: {HOST}:8443\r\nContent-Type: application/octet-stream\r\nuser-token: old-signature\r\nX-Unchanged: keep-me\r\n"
                    if chunked:
                        headers += "Transfer-Encoding: chunked\r\n\r\n"
                        chunks = [body[:13], body[13:]]
                        wire = b"".join(f"{len(part):x}\r\n".encode() + part + b"\r\n" for part in chunks if part) + b"0\r\nX-Trailer: ignored\r\n\r\n"
                    else:
                        headers += f"Content-Length: {len(body)}\r\n\r\n"
                        wire = body
                    tls.sendall(headers.encode() + wire)
                    response = http.client.HTTPResponse(tls)
                    response.begin()
                    payload = response.read()
                    return response.status, dict(response.getheaders()), payload

        def assert_response(path, result, content=b""):
            expected_status, expected_body = fixture_reply(path, content)
            status, headers, body = result
            assert status == expected_status and body == expected_body, (path, status, body)
            assert headers["X-Fixture"] == "original-response"
            assert headers["Set-Cookie"] == "fixture=one; HttpOnly"

        old = {"sauth_json": json.dumps({"sdkuid": "old-user", "sessionid": "old-session"}), "unchanged": {"unicode": "保持原样", "n": 17}}
        plain = json.dumps(old, ensure_ascii=False).encode()
        for name, content, chunked in [("plain", plain, False), ("encrypted", (ROOT / "build/proxy-fixture.bin").read_bytes(), False), ("chunked", plain, True)]:
            assert_response("/login-otp", request("/login-otp", content, chunked))
            path, received_headers, wire = records.get(timeout=5)
            header_lower = {k.lower(): v for k, v in received_headers.items()}
            decoded = decrypt_frame(wire) if name == "encrypted" else wire
            document = json.loads(decoded)
            selected = json.loads(document["sauth_json"])
            assert selected["sdkuid"] == "fixture-new-user" and selected["sessionid"] == "fixture-new-session"
            assert selected["display"] == "测试账户"
            assert document["unchanged"] == {"unicode": "保持原样", "n": 17}
            assert header_lower["user-token"] == signature(path, decoded.decode())
            assert header_lower["x-unchanged"] == "keep-me"
            assert header_lower["host"] == f"{HOST}:{upstream.server_port}"
            print(f"PASS {name} login rewrite/signature and exact upstream response")
        expect_stats(0)

        raw_body = b"raw request \x00\xfe"
        assert_response("/fixture/pass-through?x=1", request("/fixture/pass-through?x=1", raw_body, method="GET"), raw_body)
        path, received_headers, forwarded = records.get(timeout=5)
        assert forwarded == raw_body
        assert {k.lower(): v for k, v in received_headers.items()}["user-token"] == "old-signature"
        expect_stats(0)
        print("PASS non-login status/header/body pass-through without failure callback")

        # Hold one failure response while a second login snapshots the first Sauth.
        # The first callback switches selection; both callbacks must report the
        # credentials actually used by their individual in-flight requests.
        pending = queue.Queue()
        delayed = threading.Thread(target=lambda: pending.put(request("/login-otp?case=plain-failure", plain)), daemon=True)
        delayed.start()
        assert failure_arrived.wait(5)
        encrypted_result = request("/login-otp?case=encrypted-failure", plain)
        assert_response("/login-otp?case=encrypted-failure", encrypted_result)
        expect_stats(1, wait=True)
        failure_release.set()
        delayed.join(5)
        assert not delayed.is_alive()
        assert_response("/login-otp?case=plain-failure", pending.get(timeout=5))
        expect_stats(2, wait=True)
        assert_response("/login-otp?case=http-failure", request("/login-otp?case=http-failure", plain))
        expect_stats(3, wait=True)
        print("PASS plain/encrypted/HTTP failure callbacks preserve exact per-request Sauth and original responses")

        # Third callback throws on purpose; the response has already been sent
        # and the next request still succeeds. No alternate response is emitted.
        for case in ["success", "malformed", "unknown", "string-code", "float-code", "boolean-code"]:
            path = f"/login-otp?case={case}"
            assert_response(path, request(path, plain))
            expect_stats(3)
        assert_response("/fixture/nonlogin-failure", request("/fixture/nonlogin-failure", b"nonlogin"), b"nonlogin")
        expect_stats(3)
        print("PASS integer zero, malformed, unknown and noninteger codes do not notify; callback exceptions isolated")

        while not records.empty():
            records.get_nowait()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=HOST) as tls:
                tls.sendall(f"POST /fixture/malformed HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode())
                response = http.client.HTTPResponse(tls)
                response.begin()
                assert response.status == 502
                response.read()
        assert records.empty()
        expect_stats(3)
        print("PASS malformed framing rejected before upstream")

        stalls = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(2)]
        started = time.monotonic()
        line = command("STOP")
        assert line.startswith("STOPPED "), line
        print(f"stop observation: {line}; wall={time.monotonic() - started:.3f}s", flush=True)
        assert time.monotonic() - started < 5
        assert child.wait(timeout=5) == 0
        for sock in stalls:
            sock.close()
        print(f"PASS stop interrupts stalled clients ({line})")
        print("proxy integration tests passed (loopback only; no hosts/cert store mutations)")
    finally:
        failure_release.set()
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        upstream.shutdown()
        upstream.server_close()


if __name__ == "__main__":
    run()
