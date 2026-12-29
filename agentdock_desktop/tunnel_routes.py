"""Optional local HTTP/2 edge relay for Linux. See CLASH_AND_TRAFFIC.md."""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import os
from pathlib import Path
import random
import re
import secrets
import socket
import ssl
import sys
import time
from dataclasses import dataclass


def edge_args(path: Path) -> list[str]:
    if not path.exists():
        return []
    port = json.loads(path.read_text(encoding="utf-8"))["first_port"]
    if type(port) is not int or not 1024 <= port <= 65532:
        raise ValueError("Invalid local relay port")
    return ["--no-prechecks"] + [a for i in range(4) for a in ("--edge", f"127.0.0.1:{port+i}")]


@dataclass
class Route:
    name: str
    origin: str
    port: int
    delay: int = 0
    failures: int = 0
    active: int = 0
    retry: float = 0
    generation: int = 0
    successes: int = 0

    def success(self, ms):
        self.delay = round(self.delay * .7 + ms * .3 if self.delay else ms)
        self.successes += 1
        self.failures = 0
        self.retry = 0

    def fail(self):
        self.successes = 0
        self.failures += 1
        if self.failures >= 2:
            self.retry = time.monotonic() + 15 * 2 ** min(3, self.failures - 2)


def ranked(routes):
    eligible = [r for r in routes if r.delay and r.failures < 2]
    load = {r.origin: sum(n.active for n in routes if n.origin == r.origin)
            for r in eligible}
    return sorted(eligible, key=lambda r: (r.failures, load[r.origin],
                                           r.delay, r.active))


def selected(config, profile):
    names = config["nodes"]
    if not isinstance(names, list) or not 2 <= len(names) <= 12 or len(set(names)) != len(names):
        raise ValueError("Expected 2-12 distinct candidate names")
    available = {p["name"]: p for p in profile["proxies"]}
    nodes = []
    for name in names:
        if not re.search(r"(?<![\d.])0\.1倍", name):
            raise ValueError("Expected explicit 0.1x labels")
        if name not in available:
            continue
        node = available[name]
        if node.get("type") not in ("hysteria2",) or node.get("dialer-proxy"):
            raise ValueError("Unsupported proxy type or chain")
        ipaddress.ip_address(node["server"])
        nodes.append(node)
    if not nodes:
        raise ValueError("No eligible nodes")
    return nodes


async def pump(src, dst):
    while chunk := await src.read(65536):
        dst.write(chunk)
        await dst.drain()


class Router:
    def __init__(self, config, routes, auth):
        self.status = Path(config["status"])
        self.routes = routes
        self.auth = base64.b64encode(auth.encode()).decode()
        self.targets = [[], []]
        self.links = {}
        self.ctx = ssl.create_default_context()
        # cloudflared bundles the Origin CA used by the edge certificate.
        binary = Path(config["cloudflared"]).read_bytes()
        for cert in re.findall(rb"-----BEGIN CERTIFICATE-----[a-zA-Z0-9+/=\s]+-----END CERTIFICATE-----", binary):
            self.ctx.load_verify_locations(cadata=cert.decode())
        self.ctx.set_alpn_protocols(["h2"])

    async def refresh(self):
        for i in range(2):
            try:
                records = await asyncio.get_running_loop().getaddrinfo(
                    f"region{i+1}.v2.argotunnel.com", 7844, family=socket.AF_INET,
                    type=socket.SOCK_STREAM)
                ips = {a[4][0] for a in records if ipaddress.ip_address(a[4][0]).is_global}
                if ips:
                    self.targets[i] = sorted(ips)
            except OSError:
                pass
        if not all(self.targets):
            raise OSError("No public Cloudflare edge addresses")

    def request(self, slot):
        dest = random.choice(self.targets[slot % 2]) + ":7844"
        return (f"CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n"
                f"Proxy-Authorization: Basic {self.auth}\r\n\r\n").encode()

    def probe(self, route, slot):
        start = time.monotonic()
        with socket.create_connection(("127.0.0.1", route.port), 6) as conn:
            conn.sendall(self.request(slot))
            data = b""
            while not data.endswith(b"\r\n\r\n"):
                part = conn.recv(1024)
                if not part or len(data) > 4096:
                    raise OSError("No CONNECT response")
                data += part
            if not data.startswith(b"HTTP/1.1 200 "):
                raise OSError("Proxy unavailable")
            with self.ctx.wrap_socket(conn, server_hostname="h2.cftunnel.com") as tls:
                pre = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                tls.sendall(pre + bytes.fromhex("000000040000000000"))
                data = b""
                while len(data) < 33:
                    part = tls.recv(128)
                    if not part:
                        raise OSError("Short edge response")
                    data += part
                if not data.startswith(pre) or data[27] != 4:
                    raise OSError("No HTTP/2 settings")
        return max(1, (time.monotonic() - start) * 1000)

    async def check(self, route, slot):
        gen = route.generation
        try:
            ms = await asyncio.to_thread(self.probe, route, slot)
            if gen == route.generation:
                route.success(ms)
        except OSError:
            if gen == route.generation:
                route.fail()
        self.report()

    async def dial(self, route, slot):
        reader, writer = await asyncio.open_connection("127.0.0.1", route.port)
        try:
            writer.write(self.request(slot))
            await writer.drain()
            if not (await reader.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200 "):
                raise OSError("CONNECT failed")
            return reader, writer
        except BaseException:
            writer.close()
            raise

    async def handshake(self, route, slot, hello):
        # A proxy may acknowledge CONNECT before dialing. Retry only the initial
        # ClientHello, never replay TLS application data or an MCP request.
        reader, writer = await self.dial(route, slot)
        try:
            writer.write(hello)
            first = await reader.readexactly(1)
            if first != b"\x16":
                raise OSError("Edge refused handshake")
            return reader, writer, first
        except BaseException:
            writer.close()
            raise

    async def relay(self, slot, reader, writer):
        try:
            # TCP-only preflights and idle local clients must not penalize a node.
            header = await asyncio.wait_for(reader.readexactly(5), 5)
            size = int.from_bytes(header[3:], "big")
            if header[0] != 22 or not 1 <= size <= 16384:
                return
            hello = header + await asyncio.wait_for(reader.readexactly(size), 5)
            if hello[5] != 1:
                return
            for route in ranked(self.routes):
                route.active += 1
                try:
                    try:
                        upstream, remote, first = await asyncio.wait_for(self.handshake(route, slot, hello), 7)
                    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
                        route.fail()
                        continue
                    start = time.monotonic()
                    self.links[writer] = (slot, route, start)
                    jobs = [asyncio.create_task(pump(reader, remote)),
                            asyncio.create_task(pump(upstream, writer))]
                    try:
                        writer.write(first)
                        self.report()
                        await asyncio.wait(jobs, return_when=asyncio.FIRST_COMPLETED)
                        if jobs[1].done() or time.monotonic() - start < 12:
                            route.generation += 1
                            route.fail()
                    finally:
                        self.links.pop(writer, None)
                        remote.close()
                        for task in jobs:
                            task.cancel()
                        await asyncio.gather(*jobs, return_exceptions=True)
                    return
                finally:
                    route.active -= 1
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            self.report()

    def report(self):
        data = {"time": time.time(), "nodes": [
            dict(name=r.name, ms=r.delay, failures=r.failures, active=r.active)
            for r in self.routes], "links": [
                dict(slot=i, node=r.name, age=int(time.monotonic() - start))
                for i, r, start in self.links.values()]}
        out = self.status.with_suffix(".tmp")
        out.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        out.replace(self.status)

    def restore_diversity(self, good):
        # After an outage, avoid remaining on a single origin indefinitely.
        if len(self.links) != 4 or any(r.failures for _, r, _ in self.links.values()):
            return
        if min(time.monotonic()-start for _, _, start in self.links.values()) < 120:
            return
        origins = {r.origin for _, r, _ in self.links.values()}
        if len(origins) == 1 and any(r.successes >= 3 and r.origin not in origins for r in good):
            next(iter(self.links)).close()

    async def monitor(self):
        tick = 0
        while True:
            if tick and tick % 12 == 0:
                await self.refresh()
            due = [r for r in self.routes if r.retry <= time.monotonic()]
            await asyncio.gather(*(self.check(r, tick) for r in due))
            # Never disconnect all sessions just to improve latency.
            good = ranked(self.routes)
            if any(not r.failures for r in good):
                for w, (_, r, _) in self.links.items():
                    if r.failures >= 3:
                        w.close()
                        break
            self.restore_diversity(good)
            self.report()
            tick += 1
            await asyncio.sleep(10 if any(r.failures == 1 for r in self.routes) or not good else 30)


def core_config(nodes, port, auth, interface):
    user, password = auth.split(":")
    listeners = [
        {"name": f"route{i}", "type": "http", "listen": "127.0.0.1",
         "port": port + i, "proxy": node["name"],
         "users": [{"username": user, "password": password}]}
        for i, node in enumerate(nodes)
    ]
    return {"interface-name": interface, "log-level": "silent",
            "proxies": nodes, "listeners": listeners, "rules": ["MATCH,REJECT"]}


async def serve(config, routes, auth, core):
    from functools import partial
    from contextlib import AsyncExitStack
    router = Router(config, routes, auth)
    await router.refresh()
    async with AsyncExitStack() as stack:
        for slot in range(4):
            server = await asyncio.start_server(partial(router.relay, slot), "127.0.0.1",
                                                config["first_port"] + slot)
            await stack.enter_async_context(server)
        monitor = asyncio.create_task(router.monitor())
        exited = asyncio.create_task(core.wait())
        done, pending = await asyncio.wait([monitor, exited], return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        for task in done:
            task.result()
        raise RuntimeError("Tunnel relay stopped")


async def main(path):
    import yaml
    os.umask(0o077)
    edge_args(path)
    config = json.loads(path.read_text(encoding="utf-8"))
    nodes = selected(config, yaml.safe_load(Path(config["profile"]).read_text(encoding="utf-8")))
    port = config["proxy_port"]
    if type(port) is not int or not 1024 <= port <= 65536 - len(nodes):
        raise ValueError("Invalid proxy port")
    auth = "agentdock:" + secrets.token_hex(24)
    settings = core_config(nodes, port, auth, config["interface"])
    routes = [Route(n["name"], n["server"], port+i) for i, n in enumerate(nodes)]
    work = Path(config["status"]).parent / "core"
    work.mkdir(parents=True, exist_ok=True)
    core = await asyncio.create_subprocess_exec(
        config["mihomo"], "-d", str(work), "-f", "/dev/stdin",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL)
    try:
        core.stdin.write(json.dumps(settings, ensure_ascii=False).encode())
        await core.stdin.drain()
        core.stdin.close()
        await asyncio.sleep(0.5)
        await serve(config, routes, auth, core)
    finally:
        if core.returncode is None:
            core.terminate()
            await core.wait()


if __name__ == "__main__":
    asyncio.run(main(Path(sys.argv[1])))
