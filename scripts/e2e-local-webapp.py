#!/usr/bin/env python3
"""Client smoke test on isolated local processes. No VM, checkpoint or destructive migration."""

import argparse
import contextlib
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from verify_workloads import check, decode, poll, progressing, shop_matches, validate_probe


def free_ports():
    with contextlib.ExitStack() as stack:
        ports = []
        for _ in range(3):
            sock = stack.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            ports.append(str(sock.getsockname()[1]))
        return ports


@contextlib.contextmanager
def child(directory, command, env):
    with (directory / (Path(command[0]).name + ".log")).open("wb") as log:
        proc = subprocess.Popen(command, stdout=log, stderr=log, cwd=directory, env=env)
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/mv-webapp"))
    binary = parser.parse_args().binary.resolve()
    cache = "valkey" if shutil.which("valkey-server") else "redis"
    server = f"{cache}-server"
    cli = f"{cache}-cli"
    if os.geteuid() == 0 or not binary.is_file() or not all(
            shutil.which(cmd) for cmd in ["createdb", "initdb", "pg_ctl", "postgres", server, cli]):
        print("SKIPPED requires an unprivileged user, built mv-webapp, PostgreSQL and Valkey or Redis",
              file=sys.stderr)
        sys.exit(77)
    # No external PGHOST, PGUSER, service, Redis auth or application configuration.
    env = {"PATH": os.environ["PATH"], "LC_ALL": "C"}
    pg_port, cache_port, http_port = free_ports()
    run = "mv" + secrets.token_hex(6)
    with tempfile.TemporaryDirectory(prefix=run) as temp, contextlib.ExitStack() as stack:
        root = Path(temp)

        def call(*cmd, allowed=(0,)):
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env, cwd=root)
            check(result.returncode in allowed, f"{cmd[0]} exited {result.returncode}: {result.stderr}")
            return result

        print(call("postgres", "--version").stdout.strip())
        print(call(server, "--version").stdout.strip())
        password = root / "demo.password"
        password.write_text("multiverse\n")
        data = root / "pg"
        call("initdb", "-D", data, "-U", "app", "--auth-host=scram-sha-256",
             "--auth-local=trust", f"--pwfile={password}", "-E", "UTF8")
        call("pg_ctl", "-D", data, "-o", f"-h 127.0.0.1 -p {pg_port} -k {temp}",
             "-w", "-l", root / "postgres.log", "start")
        stack.callback(call, "pg_ctl", "-D", data, "-m", "fast", "-w", "stop")
        call("createdb", "-U", "app", "-h", temp, "-p", pg_port, "shop")

        cache_proc = stack.enter_context(child(root, [
            server, "--bind", "127.0.0.1", "--port", cache_port, "--save", "",
            "--appendonly", "no", "--dir", temp,
        ], env))

        def cache_command(*args, allowed=(0,)):
            check(cache_proc.poll() is None, "private cache exited")
            return call(cli, "-h", "127.0.0.1", "-p", cache_port, *args, allowed=allowed).stdout.strip()

        poll("private cache", lambda: cache_command("PING", allowed=(0, 1)), lambda v: v == "PONG")
        check(f"process_id:{cache_proc.pid}" in cache_command("INFO", "server").splitlines(),
              "unexpected process on private cache port")
        env.update(PG_HOST="127.0.0.1", PG_PORT=pg_port, VALKEY_ADDR=f"127.0.0.1:{cache_port}",
                   MV_HTTP_ADDR=f"127.0.0.1:{http_port}", MV_NODE_NAME="webapp", MV_BRANCH=run)
        app = stack.enter_context(child(root, [binary, "server"], env))

        def read():
            check(app.poll() is None, "private client exited")
            result = call(binary, "probe", "--json", allowed=(0, 1))
            if not result.stdout and "refused" in result.stderr.lower():
                return None
            return {"webapp": validate_probe(decode(result.stdout), result.returncode, "webapp")}

        baseline = poll("session startup", read, lambda d: d and d["webapp"]["ready"])
        check(shop_matches(baseline["webapp"], None, None), "wrong initial data")
        check(decode(call(binary, "order", run, "123").stdout)["ok"], "order failed")
        check(decode(call(binary, "cache-set", run).stdout)["ok"], "cache write failed")
        current = poll("both writes", read, lambda d: progressing(baseline, d)
                       and shop_matches(d["webapp"], run, 123))
        check(cache_command("CLIENT", "PAUSE", "3000", "ALL") == "OK", "cache pause failed")
        poll("observed cache timeout", read, lambda d:
             d["webapp"]["valkey_last_err"] == "timeout" and d["webapp"]["pg_ok"]
             and d["webapp"]["pg_queries"] > current["webapp"]["pg_queries"])
        healed = poll("cache recovery", read, lambda d: progressing(current, d)
                      and shop_matches(d["webapp"], run, 123))
        print(call(binary, "probe").stdout.strip())
    print(f"PASS local {cache} and PostgreSQL smoke with zero additional attempts, "
          f"{healed['webapp']['pg_queries']} SQL and {healed['webapp']['valkey_ops']} cache samples")
    print("SKIPPED Virtax fork, network partition, destructive migration and rewind in this smoke test")


if __name__ == "__main__":
    main()
