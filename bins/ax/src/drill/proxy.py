# The egress proxy of an `ax drill` sandbox (ADR-0029).
#
# The drill container sits on an internal Docker network with no route out.
# This proxy is the only other member of that network that also has a route
# out; it accepts HTTPS CONNECT requests to the package registries the drill
# named (and nothing else), to port 443 only, and never to a private,
# loopback, or link-local address. Python standard library only.
import asyncio
import ipaddress
import os
import socket

ALLOW = {h.strip().lower() for h in os.environ.get("AX_ALLOW", "").split(",") if h.strip()}
PORT = 3128
MAX_HEADER = 16 * 1024


def public(addr):
    ip = ipaddress.ip_address(addr)
    return ip.is_global and not ip.is_multicast


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle(reader, writer):
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
    except Exception:
        writer.close()
        return
    if len(head) > MAX_HEADER:
        writer.close()
        return
    line = head.split(b"\r\n", 1)[0].decode("latin-1")
    parts = line.split()
    deny = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    if len(parts) != 3 or parts[0] != "CONNECT" or ":" not in parts[1]:
        writer.write(deny)
        await writer.drain()
        writer.close()
        return
    host, _, port = parts[1].rpartition(":")
    host = host.lower().strip("[]")
    if host not in ALLOW or port != "443":
        print("denied", host, port, flush=True)
        writer.write(deny)
        await writer.drain()
        writer.close()
        return
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        addrs = [i[4][0] for i in infos if public(i[4][0])]
        if not addrs:
            raise OSError("no public address")
        up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(addrs[0], 443), 15)
    except Exception:
        writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
        writer.close()
        return
    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    await writer.drain()
    await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", PORT)
    print("ready", sorted(ALLOW), flush=True)
    async with server:
        await server.serve_forever()


asyncio.run(main())
