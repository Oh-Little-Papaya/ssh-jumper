"""Temporary loopback server, agent, restricted SSH target and authenticated clients."""
from contextlib import contextmanager, ExitStack
import hashlib
import os
from pathlib import Path
import pwd
import secrets
import select
import shutil
import socket
import subprocess as sp
import tempfile
import time

now = time.monotonic


def free_ports():
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(3)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [str(s.getsockname()[1]) for s in sockets]


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def wait_port(proc, port):
    end = now() + 15
    while now() < end and proc.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", int(port)), timeout=0.3):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"Failed to start local service on port {port}")


@contextmanager
def fixture(build, driver, limit):
    # sshd checks the ancestry of AuthorizedKeysFile. Shared /tmp is writable
    # by other users on hosted runners, even when its child directory is 0700.
    account = pwd.getpwuid(os.getuid())
    with tempfile.TemporaryDirectory(prefix=".jump-perf-", dir=account.pw_dir) as name, ExitStack() as stack:
        root = Path(name)
        ssh, ctl, target = free_ports()
        token = secrets.token_hex(32)
        env = dict(os.environ, SSHJUMP_STATE_DIR=name, XDG_STATE_HOME=name)
        env.pop("JUMP_TARGET", None)
        admin_env = dict(env, SSH_JUMP_ADMIN_TOKEN=secrets.token_hex(32))
        for key, kind in [("jump", "rsa"), ("jump_ecdsa", "ecdsa"), ("client", "ed25519"),
                          ("target", "ed25519"), ("identity", "ed25519")]:
            sp.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-f", key], cwd=root, check=True)

        def pub(key):
            return " ".join((root / (key + ".pub")).read_text().split()[:2])

        (root / "known").write_text("".join(f"[127.0.0.1]:{ssh} {pub(k)}\n"
                                            for k in ("jump", "jump_ecdsa")))
        (root / "targets").write_text(f"[perf.local]:{target} {pub('target')}\n")
        (root / "users").write_text("bench = " + "0" * 64 + ":" + pub("client") + "\n")
        (root / "permissions").write_text("[user:bench]\nallowed_assets = perf\n")
        (root / "nodes").write_text(f"[agent:perf]\ntoken = {token}\nip = 192.0.2.10\n"
                                    f"hostname = perf.local\nservice = ssh:ssh:{target}\n")
        shutil.copyfile(Path(__file__).with_name("target.py"), root / "target.py")
        user = account.pw_name
        (root / "sshd.conf").write_text(f"""ListenAddress 127.0.0.1
Port {target}
HostKey {root}/target
PidFile {root}/sshd.pid
AuthorizedKeysFile {root}/identity.pub
StrictModes yes
AuthenticationMethods publickey
PasswordAuthentication no
UsePAM no
AllowUsers {user}
DisableForwarding yes
PermitTTY no
PrintMotd no
PrintLastLog no
ForceCommand /usr/bin/python3 {root}/target.py
""")
        log = stack.enter_context((root / "service.log").open("wb"))

        def launch(cmd, child_env=env, **kwargs):
            proc = sp.Popen(cmd, cwd=root, env=child_env, stderr=log, **kwargs)
            stack.callback(stop, proc)
            return proc

        try:
            sshd = launch(["/usr/sbin/sshd", "-D", "-e", "-f", root / "sshd.conf"], stdout=log)
            wait_port(sshd, target)
            server = launch([build / "ssh_jump_server", "-p", ssh, "-a", ctl,
                             "--listen-address", "127.0.0.1", "--cluster-listen-address", "127.0.0.1",
                             "--host-key-path", root / "jump", "--users-file", root / "users",
                             "--pid-file", root / "pid", "--agent-token-file", root / "nodes",
                             "--default-target-user", user, "--target-known-hosts-file", root / "targets",
                             "--default-target-private-key", root / "identity",
                             "--permissions-file", root / "permissions", "--recording", "off",
                             "--ssh-io-threads", "4", "--ssh-idle-seconds", "1800",
                             "--max-connections", str(limit + 8)], admin_env, stdout=log)
            wait_port(server, ssh)
            agent = launch([build / "ssh_jump_agent", "-s", "127.0.0.1", "-p", ctl, "-i", "perf",
                            "-n", "perf.local", "-I", "192.0.2.10", "--forward-task-threads", "4"],
                           dict(env, SSH_JUMP_AGENT_TOKEN=token), stdout=log)
            for _ in range(80):
                result = sp.run([build / "ssh_jump_cluster_admin_tool", "--server", "127.0.0.1",
                                 "--port", ctl, "--get-node", "perf"], cwd=root, env=admin_env,
                                capture_output=True, timeout=5)
                if b"online:true" in result.stdout.replace(b" ", b""):
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError("Agent did not register")
            load = launch([driver], stdin=sp.PIPE, stdout=sp.PIPE)
            load.stdin.write((ssh + "\n").encode())
            yield Lab(root, ssh, load, server, agent, sshd)
            load.stdin.close()
            if load.wait(timeout=90) != 0:
                raise RuntimeError("SSH load driver failed")
            load.stdout.close()
            for proc in (agent, server):
                proc.terminate()
                if proc.wait(timeout=15) != 0:
                    raise RuntimeError(f"{proc.args[0].name} failed to stop cleanly")
        except Exception:
            with (root / "service.log").open("rb") as src:
                src.seek(max(0, os.fstat(src.fileno()).st_size - 1600))
                print(src.read().decode(errors="replace").replace(token, "***"), flush=True)
            raise


class Lab:
    def __init__(self, root, port, load, server, agent, sshd):
        self.root, self.load = root, load
        self.services = (server, agent, sshd)
        self.command = ["ssh", "-F", "/dev/null", "-T", "-o", "BatchMode=yes",
                        "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                        "-o", "UserKnownHostsFile=" + str(root / "known"), "-o", "ConnectTimeout=15",
                        "-i", root / "client", "-p", port, "bench@127.0.0.1", "perf"]

    def stats(self):
        data = {}
        for name, proc in zip(("server", "agent", "sshd"), self.services):
            if proc.poll() is not None:
                raise RuntimeError(f"{name} exited during benchmark")
            if name == "sshd":
                continue
            directory = Path(f"/proc/{proc.pid}")
            fields = (directory / "stat").read_text().rsplit(")", 1)[1].split()
            data[name + "_cpu_s"] = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
            data[name + "_rss_mib"] = int(fields[21]) * os.sysconf("SC_PAGE_SIZE") / 2**20
            data[name + "_fds"] = len(list((directory / "fd").iterdir()))
            data[name + "_threads"] = int(fields[17])
        return data

    def batch(self, count, expected):
        before = self.stats()
        start = now()
        self.load.stdin.write(f"{count}\n".encode())
        self.load.stdin.flush()
        if not select.select([self.load.stdout], [], [], 1200)[0]:
            raise TimeoutError("SSH load driver stalled")
        fields = self.load.stdout.readline().split()
        seconds = now() - start
        if len(fields) != 4 or int(fields[0]) != expected:
            raise RuntimeError(f"Expected {expected} successful SSH operations at {count}, got {fields}")
        stats = self.stats()
        for name in ("server", "agent"):
            key = name + "_cpu_s"
            stats[name + "_cpu_pct"] = 100 * (stats.pop(key) - before[key]) / seconds
        return dict(stats, samples=expected, seconds=seconds, ops_s=expected / seconds,
                    **dict(zip(("p50_ms", "p95_ms", "p99_ms"), map(float, fields[1:]))))

    def transfer(self, data):
        digest = hashlib.sha256(data).hexdigest().encode()
        result = {}
        for direction in ("upload", "download"):
            payload = (f"PUT {len(data)}\n".encode() + data) if direction == "upload" else b"GET\n"
            before = self.stats()
            start = now()
            with sp.Popen(self.command, cwd=self.root, stdin=sp.PIPE, stdout=sp.PIPE,
                          bufsize=0) as proc:
                try:
                    banner = b""
                    while not banner.endswith(b"PERF_READY\n"):
                        left = 30 - (now() - start)
                        if left <= 0 or not select.select([proc.stdout], [], [], left)[0]:
                            raise TimeoutError("Waiting for target sshd command")
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        if not chunk or len(banner) > 8192:
                            raise RuntimeError(f"SSH target not ready: {banner[-240:]!r}")
                        banner += chunk
                    ready = now()
                    output, _ = proc.communicate(payload, timeout=180)
                    elapsed = now() - ready
                    actual = output if direction == "upload" else hashlib.sha256(output).hexdigest().encode()
                    if proc.returncode or actual != digest:
                        raise RuntimeError(f"{direction} failed SHA-256 or SSH exit check, "
                                           f"status={proc.returncode}, bytes={len(output)}")
                    result[direction + "_mib_s"] = len(data) / 2**20 / elapsed
                    result[direction + "_ready_ms"] = (ready - start) * 1000
                    after = self.stats()
                    for name in ("server", "agent"):
                        key = name + "_cpu_s"
                        result[f"{direction}_{name}_cpu_s"] = after[key] - before[key]
                finally:
                    stop(proc)
        return result
