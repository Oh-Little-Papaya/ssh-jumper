"""Isolated loopback tests. Run from the build directory or pass server and admin paths."""
import contextlib
import hashlib
import os
from pathlib import Path
import secrets
import select
import pty
import fcntl
import signal
import struct
import termios
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return str(sock.getsockname()[1])


def expect(client, message, timeout=6):
    data = bytearray()
    end = time.monotonic() + timeout
    while message.encode() not in data:
        if not select.select([client.stdout], [], [], max(0, end - time.monotonic()))[0]:
            raise AssertionError((message, data[-300:]))
        chunk = os.read(client.stdout.fileno(), 16384)
        if not chunk:
            raise AssertionError((message, data[-300:]))
        data.extend(chunk)


def send(client, value):
    client.stdin.write(value.encode() + b"\n")
    client.stdin.flush()


def check(root, server, admin):
    ssh, ctl = port(), port()
    while ctl == ssh:
        ctl = port()
    env = dict(os.environ, SSH_JUMP_ADMIN_TOKEN=secrets.token_hex(32),
               SSHJUMP_STATE_DIR=str(root), XDG_STATE_HOME=str(root))
    for key, kind in [("host", "rsa"), ("client", "ed25519")]:
        sp.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-f", key], cwd=root, check=True)
    (root / "known").write_text("[127.0.0.1]:" + ssh + " " + (root / "host.pub").read_text())
    public = " ".join((root / "client.pub").read_text().split()[:2])
    token = secrets.token_hex(32)
    (root / "nodes").write_text("[agent:example]\ntoken = " + token +
                                "\nip = 10.10.6.66\nhostname = target.local\nservice = ssh:ssh:" + ssh + "\n")
    (root / "targets").write_text("[target.local]:" + ssh + " " + (root / "host.pub").read_text())
    permissions = root / "permissions"
    permissions.write_text("[user:ops]\nallowed_assets = example\n")
    users = root / "users"
    log = root / "server.log"
    args = [server, "-p", ssh, "-a", ctl, "--listen-address", "127.0.0.1",
            "--cluster-listen-address", "127.0.0.1", "--host-key-path", root / "host",
            "--users-file", users, "--pid-file", root / "pid", "--agent-token-file", root / "nodes",
            "-v", "--default-target-user", "inner", "--target-known-hosts-file", root / "targets",
            "--default-target-private-key", root / "client", "--permissions-file", permissions,
            "--recording", "off", "--ssh-io-threads", "2", "--max-connections", "12",
            "--ssh-idle-seconds", "4"]
    for name in ["ops", "inner", "disabled", "removed", "rotate"]:
        args.extend(["--user-hash", name + ":" + hashlib.sha256(os.urandom(32)).hexdigest()])

    @contextlib.contextmanager
    def running():
        with log.open("wb") as out:
            proc = sp.Popen(args, cwd=root, env=env, stdout=out, stderr=sp.STDOUT)
            try:
                for _ in range(200):
                    assert proc.poll() is None, log.read_text()[-800:]
                    try:
                        with socket.create_connection(("127.0.0.1", int(ssh)), 0.2):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    raise AssertionError("server startup timed out")
                yield
            finally:
                proc.terminate()
                try:
                    assert proc.wait(timeout=10) == 0, log.read_text()[-800:]
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()

    def change(*options):
        result = sp.run([admin, "--server", "127.0.0.1", "--port", ctl, *options],
                        env=env, cwd=root, capture_output=True, timeout=10)
        assert result.returncode == 0, result.stderr

    clients = []

    def connect(pty=False):
        p = sp.Popen(["ssh", "-F", "/dev/null", "-tt" if pty else "-T", "-o", "BatchMode=yes",
                      "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=" + str(root / "known"),
                      "-o", "StrictHostKeyChecking=yes", "-i", root / "client", "-p", ssh,
                      "ops@127.0.0.1"], cwd=root, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT)
        clients.append(p)
        return p

    with running():
        change("--update-user", "ops", "--public-key", public, "--must-change")
        change("--update-user", "inner", "--public-key", public)
        change("--update-user", "disabled", "--disabled")
        change("--delete-user", "removed")
        change("--update-user", "rotate", "--password", secrets.token_hex(16))
        change("--approve-session", "ops", "example")
        first = connect(True)
        expect(first, "首次使用需改密")
        password = secrets.token_hex(16)
        send(first, password)
        expect(first, "再次输入")
        send(first, password)
        expect(first, "密码已更新")
        assert first.wait(timeout=4) == 0
    saved = users.read_bytes()
    accounts = {line.split(b" = ")[0]: line for line in saved.splitlines() if b" = " in line and not line.startswith(b"#")}
    assert b"removed" not in accounts and accounts[b"disabled"].endswith(b":disabled")
    assert b":must_change" not in accounts[b"ops"] and b"PBKDF2" in accounts[b"rotate"].upper()
    try:
        with contextlib.ExitStack() as stack, running():
            assert saved == users.read_bytes(), "bootstrap overwrote the persisted accounts"
            start = time.monotonic()
            sessions = [connect() for _ in range(12)]
            for client in sessions:
                expect(client, "暂无可访问")
            print("12 concurrent menus in %.3fs" % (time.monotonic() - start))
            excess = connect()
            assert excess.wait(timeout=3) != 0
            active, idle = sessions[:2]
            # The server must not tear down TCP while OpenSSH sends its
            # disconnect. Keep stdin open until the remote menu has exited.
            for client in sessions[2:]:
                send(client, "q")
            for client in sessions[2:]:
                expect(client, "已退出")
                assert client.wait(timeout=4) == 0, client.stdout.read()
            for _ in range(10):
                send(active, "r")
                expect(active, "正在刷新", 2)
                time.sleep(0.5)
            idle.wait(timeout=3)
            assert active.poll() is None
            expect(connect(), "暂无可访问")
            # Terminate with both an incomplete handshake and live sessions.
            pending = stack.enter_context(socket.create_connection(("127.0.0.1", int(ssh)), 2))
            assert pending.recv(100).startswith(b"SSH-")
            assert saved == users.read_bytes()
    finally:
        for proc in clients:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=4)
    # A second session on the same isolated jump server is our PTY target.
    # This exercises the actual callback relay without needing privileged sshd.
    master, slave = pty.openpty()
    def resize(cols, rows):
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    try:
        with running():
            agent = sp.Popen([server.with_name("ssh_jump_agent"), "-s", "127.0.0.1", "-p", ctl,
                              "-i", "example", "-n", "target.local", "-I", "10.10.6.66",
                              "--forward-task-threads", "1", "--bridge-idle-timeout-seconds", "15"],
                             cwd=root, env=dict(env, SSH_JUMP_AGENT_TOKEN=token),
                             stdout=sp.DEVNULL, stderr=sp.STDOUT)
            try:
                for _ in range(50):
                    result = sp.run([admin, "--server", "127.0.0.1", "--port", ctl, "--get-node", "example"],
                                    cwd=root, env=env, capture_output=True, timeout=5)
                    if b'online:true' in result.stdout.replace(b" ", b""):
                        break
                    assert agent.poll() is None
                    time.sleep(0.1)
                else:
                    raise AssertionError("test Agent did not register")
                resize(121, 36)
                client = sp.Popen(["ssh", "-F", "/dev/null", "-tt", "-o", "BatchMode=yes",
                                   "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=" + str(root / "known"),
                                   "-o", "StrictHostKeyChecking=yes", "-i", root / "client", "-p", ssh,
                                   "ops@127.0.0.1", "example"], cwd=root, stdin=slave, stdout=sp.PIPE,
                                  stderr=sp.STDOUT)
                try:
                    expect(client, "暂无可访问")
                    resize(137, 45)
                    client.send_signal(signal.SIGWINCH)
                    time.sleep(0.3)
                    os.write(master, b"q\r")
                    assert client.wait(timeout=6) == 0
                finally:
                    if client.poll() is None:
                        client.kill()
                        client.wait()
            finally:
                agent.terminate()
                assert agent.wait(timeout=10) == 0
    finally:
        os.close(slave)
        os.close(master)
    assert "PTY request user=inner cols=121 rows=36" in log.read_text(), log.read_text()[-2500:]
    assert "PTY resize user=inner cols=137 rows=45" in log.read_text(), log.read_text()[-2500:]
    print("PTY size and window change reached the nested SSH server")
    for bad in [b"", b"[user:ops]\nallow_all = true\nbad_key = ignored\n"]:
        permissions.write_bytes(bad)
        result = sp.run(args, cwd=root, env=env, capture_output=True, timeout=10)
        assert result.returncode > 0 and users.read_bytes() == saved
    permissions.write_text("[user:ops]\nallowed_assets = example\n")
    malformed = saved + b"broken record\n"
    users.write_bytes(malformed)
    result = sp.run(args, cwd=root, env=env, capture_output=True, timeout=10)
    assert result.returncode > 0 and users.read_bytes() == malformed
    users.unlink()
    users.mkdir()
    result = sp.run(args, cwd=root, env=env, capture_output=True, timeout=10)
    assert result.returncode > 0 and users.is_dir()


if __name__ == "__main__":
    if not all(map(shutil.which, ("ssh", "ssh-keygen"))):
        print("SKIP: OpenSSH client tools unavailable")
        sys.exit(77)
    paths = sys.argv[1:] or ["ssh_jump_server", "ssh_jump_cluster_admin_tool"]
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp), *(Path(path).resolve() for path in paths))
