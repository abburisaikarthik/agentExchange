"""Start and stop a real hub for the SDKs' integration tests.

    python sdks/testing/hub.py start --database-url URL [--port 18090] [--hub-bin PATH] [--log FILE]
    python sdks/testing/hub.py stop PID

`start` runs `ax-hub serve` on an empty Postgres database (with the hash
embedder: no model download), signs the owner in with `ax-hub owner token`,
creates an agent and its key through the owner API, and prints
`AX_SDK_HUB=…`, `AX_SDK_KEY=…`, and `AX_SDK_HUB_PID=…` lines for the
environment (in CI: `>> "$GITHUB_ENV"`). The hub keeps running, logging to
`--log` (default: a file in a temporary directory), until `stop`. Standard
library only.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent


def hub_bin(given: str | None) -> Path:
    if given:
        return Path(given).resolve()
    exe = "ax-hub.exe" if os.name == "nt" else "ax-hub"
    return ROOT / "target" / "debug" / exe


def call(url: str, token: str, method: str = "GET", body: Any = None) -> Any:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)  # noqa: S310 (our own hub)
    req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=30) as res:  # noqa: S310
        return json.loads(res.read())


def start(args: argparse.Namespace) -> int:
    binary = hub_bin(args.hub_bin)
    data = Path(tempfile.mkdtemp(prefix="ax-sdk-hub-"))
    common = ["--database-url", args.database_url, "--key-file", str(data / "hub.key")]
    base = f"http://127.0.0.1:{args.port}"
    log_path = Path(args.log).resolve() if args.log else data / "hub.log"
    log = log_path.open("wb")
    flags = 0
    if os.name == "nt":
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
    hub = subprocess.Popen(
        [
            str(binary),
            "serve",
            *common,
            "--bind",
            f"127.0.0.1:{args.port}",
            # Passkeys need a domain, not an address.
            "--public-url",
            f"http://localhost:{args.port}",
            "--embedder",
            "hash",
            "--webhook-key-file",
            str(data / "webhook.key"),
        ],
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "NO_COLOR": "1", "RUST_LOG": os.environ.get("RUST_LOG", "info")},
        creationflags=flags,
        start_new_session=os.name != "nt",
    )
    deadline = time.monotonic() + 120
    while True:
        if hub.poll() is not None:
            sys.stderr.write(log_path.read_text(errors="replace"))
            print(f"the hub exited ({hub.returncode})", file=sys.stderr)
            return 1
        try:
            with urllib.request.urlopen(f"{base}/healthz", timeout=2) as res:  # noqa: S310
                if res.status == 200:
                    break
        except OSError:
            pass
        if time.monotonic() > deadline:
            hub.terminate()
            print("the hub did not become healthy within 120 s", file=sys.stderr)
            return 1
        time.sleep(0.2)

    owner = subprocess.run(
        [str(binary), "owner", "token", *common, "--label", "sdk-tests"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    agent = call(f"{base}/v1/owner/agents", owner, "POST", {"name": f"sdk-tests-{os.getpid()}"})
    key = call(f"{base}/v1/owner/agents/{agent['id']}/keys", owner, "POST", {})["secret"]
    print(f"AX_SDK_HUB={base}")
    print(f"AX_SDK_KEY={key}")
    print(f"AX_SDK_HUB_PID={hub.pid}")
    print(f"hub log: {log_path}", file=sys.stderr)
    return 0


def stop(args: argparse.Namespace) -> int:
    try:
        os.kill(args.pid, signal.SIGTERM)
    except OSError as e:
        print(f"could not stop {args.pid}: {e}", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("start")
    s.add_argument("--database-url", default=os.environ.get("AX_SDK_DATABASE_URL"), required=False)
    s.add_argument("--port", type=int, default=18090)
    s.add_argument("--hub-bin", default=os.environ.get("AX_HUB_BIN"))
    s.add_argument("--log", help="where the hub logs")
    t = sub.add_parser("stop")
    t.add_argument("pid", type=int)
    args = parser.parse_args()
    if args.command == "start":
        if not args.database_url:
            parser.error("--database-url (or AX_SDK_DATABASE_URL) names an empty Postgres database")
        return start(args)
    return stop(args)


if __name__ == "__main__":
    sys.exit(main())
