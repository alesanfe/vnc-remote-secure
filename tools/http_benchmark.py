#!/usr/bin/env python3
"""HTTP service-level benchmark — run ON the target host (the Pi).

Complements tools/perf_benchmark.py (storage internals) with the
end-to-end numbers the SLO actually measures: request latency on the
public surfaces plus a concurrent-clients load pass.

Endpoints are the unauthenticated surfaces of each daemon — authed
/api/v1/* reads need an operator token and are out of scope here;
their cost is dominated by the same ASGI stack measured on /.

Usage:
    python tools/http_benchmark.py [--requests 200] [--concurrency 10]

Exit 0 when every measured p95 stays under its budget; 1 otherwise.
"""

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import statistics
import struct
import sys
import threading
import time

SLOS = {
    # name: (url, p95 budget ms, acceptable status codes)
    "health_ready": ("http://127.0.0.1:8080/health/ready", 100.0, {200}),
    "health_live": ("http://127.0.0.1:8080/health/live", 100.0, {200, 429}),
    "landing_root": ("http://127.0.0.1:8000/", 500.0, {200}),
    "landing_admin": ("http://127.0.0.1:8000/admin/", 500.0, {200}),
    # 401 is the healthy answer here — the auth gateway rejects
    # unauthenticated hits by design; the latency is the point.
    "novnc_root": ("http://127.0.0.1:6080/", 500.0, {200, 401}),
}

# Authenticated reads — measured only with --auth (needs .env with
# LANDING_PASSWORD + TOTP_SECRET). Same 500 ms SLO as public reads.
AUTHED_SLOS = {
    "api_me": ("/api/v1/me", 500.0),
    "api_status": ("/api/v1/status", 500.0),
    "api_services": ("/api/v1/services", 500.0),
    "api_sessions": ("/api/v1/sessions", 500.0),
    "api_health": ("/api/v1/health", 500.0),
}

API_BASE = "http://127.0.0.1:8000"


def _env_value(path: str, key: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line.startswith(key + "="):
                    return line.split("=", 1)[1].strip().strip("'\"")
    except OSError:
        return None
    return None


def _totp(secret_b32: str) -> str:
    key = base64.b32decode(secret_b32.strip().replace(" ", ""))
    counter = int(time.time() // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off : off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def _login(env_path: str) -> str | None:
    """POST /api/v1/auth/login as admin; returns the vnc_op cookie."""
    password = _env_value(env_path, "LANDING_PASSWORD")
    secret = _env_value(env_path, "TOTP_SECRET")
    if not password:
        return None
    payload = {"username": "admin", "password": password}
    if secret:
        payload["totp"] = _totp(secret)
    body = json.dumps(payload).encode()
    conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=10)
    try:
        conn.request(
            "POST", "/api/v1/auth/login", body,
            {"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        resp.read()
        if resp.status != 200:
            return None
        for hdr, val in resp.getheaders():
            if hdr.lower() == "set-cookie" and val.startswith("vnc_op="):
                return val.split(";", 1)[0]
    finally:
        conn.close()
    return None


def _request(url: str, timeout: float = 10.0, cookie: str | None = None) -> tuple[int, float]:
    """One HTTP GET; returns (status, elapsed_ms)."""
    path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
    hostport = url.split("/")[2]
    host, _, port = hostport.partition(":")
    conn = http.client.HTTPConnection(host, int(port or 80), timeout=timeout)
    headers = {"Connection": "close"}
    if cookie:
        headers["Cookie"] = cookie
    t0 = time.perf_counter()
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        resp.read()
        return resp.status, (time.perf_counter() - t0) * 1000.0
    finally:
        conn.close()


def _pct(values, q):
    s = sorted(values)
    return s[min(len(s) - 1, max(0, round((q / 100.0) * (len(s) - 1))))]


def _bench(url: str, n: int, cookie: str | None = None, delay: float = 0.0) -> dict:
    lat, codes = [], {}
    for i in range(n):
        if delay and i:
            time.sleep(delay)
        try:
            status, ms = _request(url, cookie=cookie)
        except OSError:
            status, ms = -1, 0.0
        lat.append(ms)
        codes[status] = codes.get(status, 0) + 1
    return {
        "n": n,
        "codes": codes,
        "p50": _pct(lat, 50),
        "p95": _pct(lat, 95),
        "p99": _pct(lat, 99),
        "mean": statistics.fmean(lat),
    }


def _load(url: str, workers: int, per_worker: int) -> dict:
    """``workers`` threads × ``per_worker`` sequential requests."""
    lat, errors = [], []
    lock = threading.Lock()

    def worker():
        for _ in range(per_worker):
            try:
                status, ms = _request(url)
                if status != 200:
                    errors.append(status)
            except OSError:
                errors.append(-1)
                ms = 0.0
            with lock:
                lat.append(ms)

    threads = [threading.Thread(target=worker) for _ in range(workers)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall = time.perf_counter() - t0
    total = workers * per_worker
    return {
        "requests": total,
        "wall_s": round(wall, 2),
        "rps": round(total / wall, 1),
        "errors": len(errors),
        "p50": _pct(lat, 50),
        "p95": _pct(lat, 95),
        "p99": _pct(lat, 99),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--requests", type=int, default=200)
    ap.add_argument("--concurrency", type=int, default=10)
    ap.add_argument("--load-requests", type=int, default=50,
                    help="per worker in the load pass")
    ap.add_argument("--load-target", default="landing_root",
                    choices=list(SLOS))
    ap.add_argument("--auth", action="store_true",
                    help="also measure authed /api/v1 reads (needs .env)")
    ap.add_argument("--auth-delay", type=float, default=1.0,
                    help="seconds between authed requests — the API rate "
                    "limiter is 120/min per IP; pacing keeps every "
                    "request on the real handler path")
    ap.add_argument("--env-file", default=".env")
    args = ap.parse_args()

    results = {"sequential": {}, "load": {}}
    failed = False
    for name, (url, budget, ok_codes) in SLOS.items():
        r = _bench(url, args.requests)
        r["budget_p95"] = budget
        r["ok"] = bool(set(r["codes"]) & ok_codes) and r["p95"] <= budget
        results["sequential"][name] = r
        failed |= not r["ok"]
        print(
            f"{name:14s} {r['p50']:7.1f} {r['p95']:7.1f} {r['p99']:7.1f} "
            f"codes={r['codes']} budget_p95<{budget} -> {'OK' if r['ok'] else 'FAIL'}"
        )

    if args.auth:
        cookie = _login(args.env_file)
        if not cookie:
            print("auth login FAILED — skipping authed section")
            failed = True
        else:
            results["authed"] = {}
            for name, (path, budget) in AUTHED_SLOS.items():
                r = _bench(API_BASE + path, args.requests, cookie=cookie,
                           delay=args.auth_delay)
                r["budget_p95"] = budget
                r["ok"] = bool(r["codes"].get(200)) and r["p95"] <= budget
                results["authed"][name] = r
                failed |= not r["ok"]
                print(
                    f"{name:14s} {r['p50']:7.1f} {r['p95']:7.1f} {r['p99']:7.1f} "
                    f"codes={r['codes']} budget_p95<{budget} -> "
                    f"{'OK' if r['ok'] else 'FAIL'}"
                )

    url, load_budget, load_ok_codes = SLOS[args.load_target]
    results["load"] = _load(url, args.concurrency, args.load_requests)
    lr = results["load"]
    load_ok = lr["errors"] == 0 and lr["p95"] <= load_budget
    failed |= not load_ok
    print(
        f"load {args.concurrency}x{args.load_requests} on {args.load_target}: "
        f"{lr['rps']} rps, p95={lr['p95']:.1f}ms, errors={lr['errors']} "
        f"-> {'OK' if load_ok else 'FAIL'}"
    )
    print(json.dumps(results))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
