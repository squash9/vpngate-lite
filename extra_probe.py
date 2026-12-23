#!/usr/bin/env python3
"""Probe free public proxies for GB/TR/FR/DE and append verified ones
to out/nodes.txt in edgetunnel chain format.

Source: proxifly free-proxy-list (auto-updated). A proxy is kept only if
a request through it to ip-api.com succeeds and the exit country matches.
"""
import concurrent.futures
import json
import socket
import struct
import sys
import time
import urllib.request

COUNTRIES = {"GB": "英国", "TR": "土耳其", "FR": "法国", "DE": "德国",
             "ZA": "南非", "AU": "澳大利亚", "NZ": "新西兰", "HK": "香港",
             "TW": "台湾", "ES": "西班牙", "IT": "意大利", "CH": "瑞士",
             "SE": "瑞典", "PL": "波兰", "MY": "马来西亚", "TH": "泰国",
             "IN": "印度", "PH": "菲律宾", "BR": "巴西", "EG": "埃及",
             "NG": "尼日利亚", "IL": "以色列", "AE": "阿联酋"}
MAX_KEEP = 8          # per country
MAX_TEST = 120         # candidates tested per country
TIMEOUT = 8
LIST_URL = "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/all/data.json"


def recv_all(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise IOError("eof")
        buf += chunk
    return buf


def http_get_via_socket(sock):
    sock.sendall(b"GET /json?fields=countryCode,query HTTP/1.0\r\nHost: ip-api.com\r\n\r\n")
    data = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > 65536:
            break
    body = data.split(b"\r\n\r\n", 1)[-1]
    return json.loads(body.decode("utf-8", "ignore"))


def test_socks5(ip, port):
    with socket.create_connection((ip, port), timeout=TIMEOUT) as s:
        s.settimeout(TIMEOUT)
        s.sendall(b"\x05\x01\x00")
        if recv_all(s, 2) != b"\x05\x00":
            raise IOError("socks5 auth")
        host = b"ip-api.com"
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack(">H", 80))
        head = recv_all(s, 4)
        if head[1] != 0:
            raise IOError("socks5 connect")
        atyp = head[3]
        if atyp == 1:
            recv_all(s, 4)
        elif atyp == 3:
            recv_all(s, recv_all(s, 1)[0])
        elif atyp == 4:
            recv_all(s, 16)
        recv_all(s, 2)
        return http_get_via_socket(s)


def test_http(ip, port):
    with socket.create_connection((ip, port), timeout=TIMEOUT) as s:
        s.settimeout(TIMEOUT)
        s.sendall(b"GET http://ip-api.com/json?fields=countryCode,query HTTP/1.0\r\nHost: ip-api.com\r\n\r\n")
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) > 65536:
                break
        body = data.split(b"\r\n\r\n", 1)[-1]
        return json.loads(body.decode("utf-8", "ignore"))


def test_one(entry):
    cc, proto, ip, port = entry
    start = time.time()
    try:
        if proto == "socks5":
            result = test_socks5(ip, port)
        else:
            result = test_http(ip, port)
        if result.get("countryCode") == cc:
            return (cc, proto, ip, port, time.time() - start)
    except Exception:
        pass
    return None


def main():
    out_path = sys.argv[sys.argv.index("--append") + 1] if "--append" in sys.argv else "out/nodes.txt"
    try:
        with urllib.request.urlopen(LIST_URL, timeout=30) as resp:
            data = json.load(resp)
    except Exception as e:
        print(f"extra_probe: list fetch failed: {e}")
        return
    candidates = []
    for cc in COUNTRIES:
        pool = [x for x in data
                if x.get("geolocation", {}).get("country") == cc
                and x.get("protocol") in ("socks5", "http")]
        pool.sort(key=lambda x: 0 if x.get("anonymity") == "elite" else 1)
        candidates += [(cc, x["protocol"], x["ip"], int(x["port"])) for x in pool[:MAX_TEST]]
    print(f"extra_probe: testing {len(candidates)} candidates")
    kept = {cc: [] for cc in COUNTRIES}
    with concurrent.futures.ThreadPoolExecutor(40) as ex:
        for r in ex.map(test_one, candidates):
            if r:
                kept[r[0]].append(r)
    try:
        edges = [ln.strip() for ln in open("edge_hosts.txt", encoding="utf-8")
                 if ln.strip() and not ln.startswith("#")]
    except OSError:
        edges = []
    if not edges:
        edges = ["www.shopify.com:443", "www.wto.org:8443"]
    lines = []
    for cc, name in COUNTRIES.items():
        good = sorted(kept[cc], key=lambda r: r[4])[:MAX_KEEP]
        print(f"extra_probe: {cc} kept {len(good)}")
        for i, (_, proto, ip, port, _) in enumerate(good, 1):
            edge = edges[(i - 1) % len(edges)]
            if ":" not in edge:
                edge += ":443"
            lines.append(f"{edge}#{name}-公共-{i:02d}${proto}://{ip}:{port}")
    if lines:
        with open(out_path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    print(f"extra_probe: appended {len(lines)} lines to {out_path}")


if __name__ == "__main__":
    main()
