"""Loopback-only E2E regression suite for the 3-layer MCP upgrade:
  1. Concurrent stdio MCP (no head-of-line blocking, notifications/cancelled, notifications/progress)
  2. Background command jobs (wait_seconds auto-backgrounding, background=true, incremental UTF-8
     get_command_output, list_commands, cancel_command, partial output retention on sync timeout)
  3. SSH connection pooling & channel multiplexing (reuse across commands, stale-connection
     recovery, and cache invalidation when known_hosts changes)

Run: python tests/mcp_async_pool_e2e.py --exe target/debug/meatshell
"""
import argparse
import json
import logging
import os
import pathlib
import queue
import socket
import subprocess
import tempfile
import threading
import time

import paramiko

logging.getLogger("paramiko").setLevel(logging.CRITICAL)
PASSWORD = "loopback-fixture-only"


def background(fn, *args):
    threading.Thread(target=fn, args=args, daemon=True).start()


class ScriptedServer(paramiko.ServerInterface):
    def __init__(self, node):
        self.node = node

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        self.node.auth_count += 1
        if username == "fixture" and password == PASSWORD:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return (
            paramiko.OPEN_SUCCEEDED
            if kind == "session"
            else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
        )

    def check_channel_exec_request(self, channel, command):
        cmd = command.decode("utf-8", errors="replace")
        self.node.exec_commands.append(cmd)
        ev = self.node.exec_events.get(cmd)
        if ev is not None:
            ev.set()

        def run():
            # Wait for paramiko to emit SSH_MSG_CHANNEL_SUCCESS after this
            # callback returns True before writing channel data/close.
            time.sleep(0.05)
            try:
                if cmd.startswith("echo:"):
                    payload = cmd[len("echo:"):]
                    channel.sendall((payload + "\n").encode("utf-8"))
                    channel.send_exit_status(0)
                elif cmd.startswith("sleep:"):
                    secs = float(cmd[len("sleep:"):])
                    end = time.monotonic() + secs
                    while time.monotonic() < end and not channel.closed:
                        time.sleep(0.05)
                    if not channel.closed:
                        channel.sendall(f"slept:{secs}\n".encode("utf-8"))
                        channel.send_exit_status(0)
                elif cmd.startswith("stream:"):
                    steps = int(cmd[len("stream:"):])
                    channel.sendall_stderr("开始执行\n".encode("utf-8"))
                    for i in range(1, steps + 1):
                        if channel.closed:
                            return
                        channel.sendall(f"第{i}步\n".encode("utf-8"))
                        time.sleep(0.35)
                    if not channel.closed:
                        channel.send_exit_status(0)
                elif cmd == "partial_hang":
                    channel.sendall(b"partial-stdout-before-timeout\n")
                    channel.sendall_stderr(b"partial-stderr\n")
                    deadline = time.monotonic() + 15
                    while time.monotonic() < deadline and not channel.closed:
                        time.sleep(0.05)
                elif cmd.startswith("hang:"):
                    channel.sendall(b"hanging-started\n")
                    deadline = time.monotonic() + 20
                    while time.monotonic() < deadline and not channel.closed:
                        time.sleep(0.05)
                    self.node.hang_closed.set()
                else:
                    channel.sendall(f"ok:{cmd}\n".encode("utf-8"))
                    channel.send_exit_status(0)
            except (EOFError, OSError, paramiko.SSHException):
                if cmd.startswith("hang:"):
                    self.node.hang_closed.set()
            finally:
                try:
                    channel.close()
                except (EOFError, OSError, paramiko.SSHException):
                    pass

        background(run)
        return True


class ScriptedNode:
    def __init__(self):
        self.key = paramiko.RSAKey.generate(2048)
        self.auth_count = 0
        self.exec_commands = []
        self.exec_events = {}
        self.hang_closed = threading.Event()
        self.transports = []
        self.channels = []
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        background(self.accept)

    def accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            background(self.serve, conn)

    def serve(self, conn):
        transport = paramiko.Transport(conn)
        self.transports.append(transport)
        transport.add_server_key(self.key)
        server = ScriptedServer(self)
        try:
            transport.start_server(server=server)
            while transport.is_active():
                ch = transport.accept(0.2)
                if ch is not None:
                    self.channels.append(ch)
        except (EOFError, OSError, paramiko.SSHException):
            pass
        finally:
            transport.close()

    def close(self):
        self.listener.close()
        for t in self.transports:
            t.close()


class StdioMcpClient:
    """Persistent bidirectional JSON-RPC client over `meatshell mcp serve` stdio."""

    def __init__(self, exe, profile_dir):
        self.proc = subprocess.Popen(
            [str(exe), "--data-dir", str(profile_dir), "mcp", "serve"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self.lock = threading.Lock()
        self.responses = {}
        self.waiters = {}
        self.notifications = queue.Queue()
        self.next_id = 1
        background(self._reader)

    def _reader(self):
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" in msg and msg["id"] is not None:
                req_id = msg["id"]
                with self.lock:
                    self.responses[req_id] = msg
                    ev = self.waiters.get(req_id)
                    if ev is not None:
                        ev.set()
            else:
                self.notifications.put(msg)

    def send_raw(self, payload):
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def send_request(self, method, params=None):
        with self.lock:
            req_id = self.next_id
            self.next_id += 1
            self.waiters[req_id] = threading.Event()
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self.send_raw(payload)
        return req_id

    def wait_response(self, req_id, timeout=15):
        with self.lock:
            ev = self.waiters[req_id]
        assert ev.wait(timeout), f"timed out waiting for response id={req_id}"
        with self.lock:
            return self.responses.pop(req_id)

    def call_tool(self, name, arguments, meta=None, timeout=15):
        params = {"name": name, "arguments": arguments}
        if meta is not None:
            params["_meta"] = meta
        req_id = self.send_request("tools/call", params)
        return self.wait_response(req_id, timeout=timeout)

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        self.proc.wait(timeout=10)
        assert self.proc.returncode == 0, self.proc.stderr.read()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", required=True, type=pathlib.Path)
    exe = parser.parse_args().exe.resolve()
    # Loopback fixture: never route through inherited proxies.
    for name in ("ALL_PROXY", "all_proxy"):
        os.environ.pop(name, None)

    node = ScriptedNode()
    try:
        with tempfile.TemporaryDirectory(prefix="meatshell-mcp-async-") as directory:
            profile = pathlib.Path(directory) / "profile"
            profile.mkdir()
            sessions_path = profile / "sessions.json"
            known_hosts_path = profile / "known_hosts"

            def write_config():
                sessions_path.write_text(
                    json.dumps(
                        {
                            "sessions": [
                                {
                                    "id": "s1",
                                    "name": "loopback",
                                    "host": "127.0.0.1",
                                    "port": node.port,
                                    "user": "fixture",
                                    "auth": "password",
                                    "password": PASSWORD,
                                    "kind": "ssh",
                                }
                            ],
                            "defaults_rev": 3,
                            "mcp_enabled": True,
                            "mcp_use_saved_credentials": True,
                            "mcp_allow_commands": True,
                            "mcp_allow_file_transfers": True,
                        }
                    ),
                    encoding="utf-8",
                )

            def write_known_hosts(trusted=True):
                if trusted:
                    known_hosts_path.write_text(
                        f"127.0.0.1:{node.port} {node.key.get_name()} {node.key.get_base64()}\n",
                        encoding="utf-8",
                    )
                else:
                    known_hosts_path.write_text("", encoding="utf-8")

            write_config()
            write_known_hosts(True)

            client = StdioMcpClient(exe, profile)
            try:
                # Initialize
                init_id = client.send_request(
                    "initialize",
                    {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "async-e2e", "version": "1"},
                    },
                )
                init_resp = client.wait_response(init_id)
                assert init_resp["result"]["serverInfo"]["name"] == "meatshell", init_resp
                client.send_raw({"jsonrpc": "2.0", "method": "notifications/initialized"})

                # 1. Layer 1 + Layer 3: Non-blocking concurrent stdio + SSH connection reuse
                slow_started = threading.Event()
                node.exec_events["sleep:2.5"] = slow_started
                slow_id = client.send_request(
                    "tools/call",
                    {
                        "name": "run_command",
                        "arguments": {"session_id": "s1", "command": "sleep:2.5", "timeout_seconds": 10},
                    },
                )
                assert slow_started.wait(5), (
                    "slow command never reached SSH server",
                    client.responses.get(slow_id),
                )

                t0 = time.monotonic()
                ping_id = client.send_request("ping")
                fast_id = client.send_request(
                    "tools/call",
                    {
                        "name": "run_command",
                        "arguments": {"session_id": "s1", "command": "echo:concurrent-ok"},
                    },
                )
                ping_resp = client.wait_response(ping_id, timeout=2)
                fast_resp = client.wait_response(fast_id, timeout=2)
                elapsed_fast = time.monotonic() - t0
                assert "result" in ping_resp, ping_resp
                assert fast_resp["result"]["structuredContent"]["stdout"] == "concurrent-ok\n", fast_resp
                assert elapsed_fast < 1.5, f"concurrent calls were blocked ({elapsed_fast:.2f}s)"

                slow_resp = client.wait_response(slow_id, timeout=6)
                assert slow_resp["result"]["structuredContent"]["stdout"] == "slept:2.5\n", slow_resp
                # Both commands must have multiplexed over ONE pooled SSH transport!
                assert len(node.transports) == 1 and node.auth_count == 1, (
                    len(node.transports),
                    node.auth_count,
                )
                print(
                    f"PASS: Layer 1+3 concurrent stdio (ping + fast cmd in {elapsed_fast:.2f}s while slow cmd ran) "
                    "and SSH connection reuse (1 transport, 1 auth)"
                )

                # 2. Layer 1: notifications/cancelled aborts in-flight stdio tool call promptly
                cancel_started = threading.Event()
                node.exec_events["sleep:10"] = cancel_started
                cancel_req_id = client.send_request(
                    "tools/call",
                    {
                        "name": "run_command",
                        "arguments": {"session_id": "s1", "command": "sleep:10", "timeout_seconds": 20},
                    },
                )
                assert cancel_started.wait(5)
                t_cancel = time.monotonic()
                client.send_raw(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": cancel_req_id},
                    }
                )
                cancel_resp = client.wait_response(cancel_req_id, timeout=3)
                assert cancel_resp.get("error", {}).get("code") == -32800, cancel_resp
                assert time.monotonic() - t_cancel < 2.0
                print("PASS: Layer 1 stdio notifications/cancelled aborts in-flight command")

                # 3. Layer 1: notifications/progress emitted during long command
                prog_resp = client.call_tool(
                    "run_command",
                    {"session_id": "s1", "command": "sleep:5.6", "timeout_seconds": 15},
                    meta={"progressToken": "tok-progress"},
                    timeout=12,
                )
                assert prog_resp["result"]["structuredContent"]["exit_code"] == 0, prog_resp
                progress_msgs = []
                while not client.notifications.empty():
                    note = client.notifications.get_nowait()
                    if note.get("method") == "notifications/progress":
                        progress_msgs.append(note)
                assert any(
                    m.get("params", {}).get("progressToken") == "tok-progress"
                    for m in progress_msgs
                ), progress_msgs
                print(f"PASS: Layer 1 notifications/progress emitted ({len(progress_msgs)} heartbeat(s))")

                # 4. Layer 2: wait_seconds auto-backgrounding + incremental UTF-8 get_command_output
                t_bg = time.monotonic()
                bg_start = client.call_tool(
                    "run_command",
                    {
                        "session_id": "s1",
                        "command": "stream:4",
                        "wait_seconds": 1,
                    },
                )
                assert not bg_start["result"].get("isError"), bg_start
                sc = bg_start["result"]["structuredContent"]
                assert time.monotonic() - t_bg < 2.2
                assert sc["status"] == "running", sc
                job_id = sc["job_id"]
                assert job_id.startswith("job-"), sc
                full_stdout = sc["stdout"]
                full_stderr = sc["stderr"]
                out_off = sc["next_stdout_offset"]
                err_off = sc["next_stderr_offset"]

                # Poll incrementally with long-poll wait_seconds until completion.
                for _ in range(10):
                    poll = client.call_tool(
                        "get_command_output",
                        {
                            "job_id": job_id,
                            "stdout_offset": out_off,
                            "stderr_offset": err_off,
                            "wait_seconds": 3,
                            "max_bytes": 1024,
                        },
                    )
                    assert not poll["result"].get("isError"), poll
                    psc = poll["result"]["structuredContent"]
                    full_stdout += psc["stdout"]
                    full_stderr += psc["stderr"]
                    out_off = psc["next_stdout_offset"]
                    err_off = psc["next_stderr_offset"]
                    if psc["status"] == "completed":
                        assert psc["exit_code"] == 0, psc
                        break
                else:
                    raise AssertionError("background stream job never completed")

                assert full_stdout == "第1步\n第2步\n第3步\n第4步\n", repr(full_stdout)
                assert full_stderr == "开始执行\n", repr(full_stderr)
                print("PASS: Layer 2 wait_seconds auto-backgrounding + incremental UTF-8 polling")

                # 5. Layer 2: background=true + list_commands + cancel_command
                hang_started = threading.Event()
                node.exec_events["hang:1"] = hang_started
                t_instant = time.monotonic()
                bg_only = client.call_tool(
                    "run_command",
                    {"session_id": "s1", "command": "hang:1", "background": True},
                )
                assert time.monotonic() - t_instant < 1.0
                hang_job_id = bg_only["result"]["structuredContent"]["job_id"]
                assert hang_started.wait(5), "background job never started on SSH server"

                listed = client.call_tool("list_commands", {"status": "running"})
                running_ids = [j["job_id"] for j in listed["result"]["structuredContent"]["jobs"]]
                assert hang_job_id in running_ids, listed

                cancelled = client.call_tool(
                    "cancel_command", {"job_id": hang_job_id, "signal": "TERM"}
                )
                assert cancelled["result"]["structuredContent"]["status"] == "cancelled", cancelled
                assert node.hang_closed.wait(3), "cancelled background job channel did not close"
                print("PASS: Layer 2 background=true + list_commands + cancel_command")

                # 6. Layer 2: Synchronous timeout preserves partial stdout/stderr
                partial = client.call_tool(
                    "run_command",
                    {"session_id": "s1", "command": "partial_hang", "timeout_seconds": 1},
                )
                psc = partial["result"]["structuredContent"]
                assert psc["timed_out"] is True, psc
                assert "partial-stdout-before-timeout" in psc["stdout"], psc
                assert "partial-stderr" in psc["stderr"], psc
                print("PASS: Layer 2 synchronous timeout preserves partial stdout/stderr")

                # Still only 1 SSH transport reused across ALL tests so far!
                assert len(node.transports) == 1, f"expected 1 pooled transport, got {len(node.transports)}"

                # 7. Layer 3: Transparent recovery after server drops pooled transport
                node.transports[-1].close()
                time.sleep(0.15)
                recovered = client.call_tool(
                    "run_command",
                    {"session_id": "s1", "command": "echo:after-drop"},
                )
                assert not recovered["result"].get("isError"), recovered
                assert recovered["result"]["structuredContent"]["stdout"] == "after-drop\n", recovered
                assert len(node.transports) == 2, len(node.transports)
                print("PASS: Layer 3 transparent reconnect after server-side drop of pooled transport")

                # 8. Layer 3: known_hosts removal invalidates pooled connection and fails closed
                write_known_hosts(False)
                untrusted = client.call_tool(
                    "run_command",
                    {"session_id": "s1", "command": "echo:must-fail"},
                )
                assert untrusted["result"].get("isError"), f"untrusted host reused pooled conn: {untrusted}"
                write_known_hosts(True)
                print("PASS: Layer 3 known_hosts change invalidates pool cache and fails closed")
            finally:
                client.close()
                # Confirm clean shutdown disconnected pooled transports.
                deadline = time.monotonic() + 3
                while any(t.is_active() for t in node.transports) and time.monotonic() < deadline:
                    time.sleep(0.05)
                assert not any(t.is_active() for t in node.transports), "stdio EOF left pooled SSH active"
                print("PASS: clean stdio EOF shutdown closes pooled SSH transports")
    finally:
        node.close()


if __name__ == "__main__":
    main()
