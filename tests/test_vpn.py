import importlib.util
import json
import os
import select
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


def prepare_helper(support):
    subprocess.run(
        [
            "node",
            "--experimental-strip-types",
            "--input-type=module",
            "-e",
            'import { prepareHelper } from "./src/vpn-helper.ts"; await prepareHelper(process.argv[1]);',
            str(support),
        ],
        check=True,
        timeout=10,
    )
    return support / "vpn.py"


# Replace the gateway with a local PTY conversation and a disconnected VPNFD.
FAKE_GATEWAY = r"""
import os, shlex, socket, subprocess, sys, signal
assert "dummy-password" not in sys.argv and "123456" not in sys.argv
if "--authenticate" in sys.argv:
    assert "--user=alex" in sys.argv
    sys.stderr.write("Password: ")
    sys.stderr.flush()
    assert input() == "dummy-password"
    if os.environ["TEST_RESPONSE"] == "True":
        sys.stderr.write("Response: ")
        sys.stderr.flush()
        assert input() == "123456"
    print("COOKIE='dummy-session'\nCONNECT_URL='https://node.example.com/target'")
    print("FINGERPRINT='pin-sha256:dummy'\nRESOLVE='node.example.com:192.0.2.4'")
    print("EXTRA='must-not-persist'")
    sys.exit(0)
assert "--non-inter" in sys.argv and "--cookie-on-stdin" in sys.argv
assert "--servercert=pin-sha256:dummy" in sys.argv
assert "--resolve=node.example.com:192.0.2.4" in sys.argv
assert sys.argv[-1] == "https://node.example.com/target"
assert "dummy-session" not in sys.argv
assert input() == "dummy-session"
if os.environ.get("TEST_FAILURE"):
    print(os.environ["TEST_FAILURE"])
    sys.exit(1)
def stop(sig, frame):
    with open("signals", "a") as f:
        print(signal.Signals(sig).name, file=f)
    sys.exit(0)
signal.signal(signal.SIGHUP, stop)
signal.signal(signal.SIGINT, stop)
a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
env = dict(os.environ, VPNFD=str(b.fileno()), INTERNAL_IP4_ADDRESS="192.0.2.1",
           INTERNAL_IP4_MTU="1400", INTERNAL_IP4_DNS="192.0.2.2")
script = shlex.split(sys.argv[sys.argv.index("--script") + 1])
assert "dummy-password" not in sys.argv and "123456" not in sys.argv
with subprocess.Popen(script, pass_fds=(b.fileno(),), env=env) as proxy:
    try:
        print("CSTP connected.", flush=True)
        proxy.wait()
    finally:
        if proxy.poll() is None:
            proxy.terminate()
"""


class TestVPN(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        helper = prepare_helper(Path(temp.name))
        spec = importlib.util.spec_from_file_location("vpn", helper)
        cls.vpn = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.vpn)

    def test_helper_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            support = Path(tmp) / "App Support"
            script = prepare_helper(support)
            self.assertEqual(script.stat().st_mode & 0o777, 0o600)
            original = script.read_bytes()
            inode = script.stat().st_ino
            prepare_helper(support)
            self.assertEqual(script.stat().st_ino, inode)
            script.write_text("outdated")
            prepare_helper(support)
            self.assertEqual(script.read_bytes(), original)
            self.assertEqual(list(support.iterdir()), [script])

    def setUp(self):
        self.settings = {
            "gateway": "https://vpn.example.com:8443/team",
            "username": "alex",
            "port": "23456",
        }

    def test_preferences(self):
        config = self.vpn.Config(self.settings)
        argv = config.login_command()
        self.assertEqual(config.port, 23456)
        self.assertEqual(argv[-1], self.settings["gateway"])
        self.assertTrue(config.script.endswith(" -D 23456"))
        self.assertIn("--user=alex", argv)
        self.assertFalse(any(arg.startswith("--authgroup") for arg in argv))
        argv = self.vpn.Config(dict(self.settings, authGroup="Team A")).login_command()
        self.assertIn("--authgroup=Team A", argv)

    def test_invalid_settings(self):
        for field, values in {
            "port": ["0", "1023", "65536", "1234 -g", "1.23"],
            "gateway": [
                "http://vpn.example.com",
                "--help",
                "https://example.com:99999",
                "https://example.com/?token=abc",
            ],
            "username": [" ", "user\nname"],
        }.items():
            for value in values:
                with (
                    self.subTest(field=field, value=value),
                    self.assertRaises(RuntimeError),
                ):
                    self.vpn.Config({**self.settings, field: value})

    def test_prompts(self):
        self.assertFalse(self.vpn.next_prompt(b"Passwo", 0))
        self.assertTrue(self.vpn.next_prompt(b"login\r\nPassword: ", 0))
        self.assertTrue(self.vpn.next_prompt(b"Response:", 1))
        for phase in (1, 2):
            with self.assertRaises(RuntimeError):
                self.vpn.next_prompt(b"Password:", phase)

    def test_invalid_credentials(self):
        for payload in (
            r'{"password":"dummy","response":"123","useResponse":true}',
            r'{"password":"dummy\n","response":"123456"}',
        ):
            result = subprocess.run(
                [sys.executable, "-I", "-B", self.vpn.__file__],
                input=payload,
                check=False,
                capture_output=True,
                text=True,
                timeout=3,
            )
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("dummy", result.stdout + result.stderr)

    def test_reconnect_with_time_wait(self):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            endpoint = listener.getsockname()
            with socket.create_connection(endpoint, timeout=2) as client:
                # Close the server side first to leave the listener port in TIME_WAIT.
                peer, _ = listener.accept()
                peer.close()
                self.assertEqual(client.recv(1), b"")
        with patch.object(self.vpn.time, "sleep"):
            self.vpn.wait_for_port(endpoint[1])

    def test_reconnect_rejects_live_listener(self):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            with (
                patch.object(self.vpn.time, "sleep"),
                self.assertRaisesRegex(RuntimeError, "Cannot bind port"),
            ):
                self.vpn.wait_for_port(listener.getsockname()[1])

    def test_orphan_identity_checks(self):
        uid = os.getuid()
        listener = f"p4321\nR1\ncocproxy\nu{uid}\nf6\n"
        cwd = f"p4321\nfcwd\nn{os.getcwd()}\n"
        command = f"1 {uid} /opt/homebrew/bin/ocproxy -D 21080\n"
        for records in (
            [listener.replace("R1", "R23")],
            [listener.replace("cocproxy", "cother")],
            [listener.replace(f"u{uid}", f"u{uid + 1}")],
            [listener, "n/other-support-dir"],
            [listener, cwd, command.replace("21080", "21081")],
            [listener, cwd, command.replace("/opt/homebrew", "/tmp")],
            [listener, cwd, command.replace("1 ", "23 ", 1)],
        ):
            with (
                self.subTest(records=records),
                patch.object(subprocess, "check_output", side_effect=records),
                patch.object(os, "kill") as kill,
            ):
                self.vpn.stop_orphan(21080)
                kill.assert_not_called()
        with (
            patch.object(
                subprocess, "check_output", side_effect=[listener, cwd, command]
            ),
            patch.object(os, "kill") as kill,
        ):
            self.vpn.stop_orphan(21080)
            kill.assert_called_once_with(4321, self.vpn.signal.SIGTERM)

    def test_stale_proxy(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            self.assertEqual(
                self.vpn.checked_status(f"connected {port}"), f"degraded {port}"
            )
            self.assertEqual(
                self.vpn.checked_status(f"connecting {port}"), f"connecting {port}"
            )

    def test_stop_survives_client_closing_before_acknowledgement(self):
        for command in (b"stop", b"logout"):
            with self.subTest(command=command):
                client, peer = socket.socketpair()
                with client:
                    client.sendall(command + b"\n")
                control = Mock()
                control.accept.return_value = (peer, None)
                stop = Mock(return_value=True)
                self.assertTrue(self.vpn.handle_control(control, None, stop=stop))
                stop.assert_called_once_with(command == b"logout")

    def test_proxy_health_requires_consecutive_failures(self):
        with (
            patch.object(self.vpn.time, "monotonic", return_value=0) as clock,
            patch.object(
                self.vpn,
                "proxy_ready",
                side_effect=[False, False, True, False, False, False],
            ) as probe,
        ):
            health = self.vpn.ProxyHealth()
            # A successful probe restores the normal five-second interval.
            for now in (4, 5, 5.5, 6, 7, 11, 12, 13):
                clock.return_value = now
                self.assertFalse(health.failed(23456))
            clock.return_value = 14
            self.assertTrue(health.failed(23456))
            self.assertEqual(probe.call_count, 6)

    def test_recovery_budget_and_credentials(self):
        for times, attempts in [([0, 10, 20], 3), ([0, 10, 300, 301], 4)]:
            with (
                self.subTest(times=times),
                patch.object(self.vpn.time, "monotonic", side_effect=times),
                patch.object(self.vpn, "run_tunnel", return_value=True) as tunnel,
                patch.object(self.vpn, "notify_views"),
            ):
                credentials = {"password": "dummy-password", "response": "123456"}
                self.vpn.supervise(None, None, None, "connect", credentials)
                calls = [call.args[-2:] for call in tunnel.call_args_list]
                self.assertEqual(
                    calls,
                    [("connect", credentials)] + [("recover", {})] * (attempts - 1),
                )

    def test_failed_recovery_stops_without_interactive_login(self):
        with (
            patch.object(
                self.vpn,
                "run_tunnel",
                side_effect=[True, RuntimeError("Session expired")],
            ) as tunnel,
            patch.object(self.vpn, "notify_views"),
        ):
            self.vpn.supervise(None, None, None, "resume", {})
            self.assertEqual(tunnel.call_count, 2)

    def test_session(self):
        for use_response in (True, False):
            with self.subTest(use_response=use_response):
                self.run_session(use_response)

    def test_unresponsive_proxy_recovers_with_saved_session(self):
        self.run_session(True, recover=True)

    def run_session(self, use_response, recover=False):
        with tempfile.TemporaryDirectory(dir="/tmp") as home:
            env = dict(os.environ, HOME=home)
            support = Path(home) / "Application Support" / ("long-path-" * 12)
            helper = prepare_helper(support)
            base = support / "session"
            base.mkdir(mode=0o700)
            subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import socket; socket.socket(socket.AF_UNIX).bind('session/control')",
                ],
                cwd=support,
                check=True,
            )
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]

            def request(command):
                return subprocess.check_output(
                    [sys.executable, "-I", "-B", helper, command],
                    cwd=support,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    timeout=4,
                ).strip()

            self.assertEqual(request("status"), "offline")
            fake = Path(home) / "openconnect"
            fake.write_text(f"#!{sys.executable}\n{FAKE_GATEWAY}")
            fake.chmod(0o700)
            env["TEST_RESPONSE"] = str(use_response)
            payload = {
                **self.settings,
                "port": str(port),
                "useResponse": use_response,
                "password": "dummy-password",
            }
            if use_response:
                payload["response"] = "123456"
            code = """
import vpn
vpn.PREFIXES = (str(vpn.Path.home()), *vpn.PREFIXES)
assert vpn.find("openconnect") == str(vpn.Path.home() / "openconnect")
class FakeKeychain:
    def __init__(self, data):
        self.path = vpn.Path("mock-session")
    def access(self, action, value=None):
        if action == "save":
            self.path.write_bytes(value)
        elif action == "delete":
            self.path.unlink(missing_ok=True)
        elif action == "read" and self.path.exists():
            return vpn.json.loads(self.path.read_bytes())
        else:
            return self.path.exists()
vpn.Keychain = FakeKeychain
probe = vpn.proxy_ready
def test_probe(port):
    if vpn.Path("unresponsive").exists() and not vpn.Path("signals").exists():
        return False
    return probe(port)
vpn.proxy_ready = test_probe
vpn.main()
"""
            with subprocess.Popen(
                [sys.executable, "-c", code],
                env=env,
                cwd=support,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            ) as session:
                try:
                    session.stdin.write(json.dumps(payload) + "\n")
                    session.stdin.close()
                    self.assertTrue(select.select([session.stdout], [], [], 6)[0])
                    self.assertEqual(session.stdout.readline(), "OK\n")
                    self.assertTrue(request("status").startswith(f"connected {port} "))
                    self.assertTrue((base / "control").is_socket())
                    self.assertTrue((base / "lock").is_file())
                    self.assertFalse((Path(home) / ".ocp-raycast").exists())
                    duplicate = subprocess.run(
                        [
                            sys.executable,
                            "-c",
                            "import vpn\nwith vpn.control_socket(): pass",
                        ],
                        env=env,
                        cwd=support,
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=3,
                    )
                    self.assertIn("Proxy already running", duplicate.stderr)
                    self.assertTrue(request("status").startswith(f"connected {port} "))
                    if recover:
                        session.stdout.close()
                        (support / "unresponsive").touch()
                        for _ in range(120):
                            if (support / "signals").exists() and request(
                                "status"
                            ).startswith(f"connected {port} "):
                                break
                            time.sleep(0.1)
                        else:
                            self.fail("The helper did not restore the proxy")
                        self.assertEqual(
                            (support / "signals").read_text().strip(), "SIGHUP"
                        )
                        (support / "signals").unlink()
                        (support / "unresponsive").unlink()
                    request("stop")
                    self.assertEqual(session.wait(timeout=5), 0)
                    self.assertEqual(request("status"), "offline")
                    self.assertFalse((base / "control").exists())
                finally:
                    if session.poll() is None:
                        session.kill()

            saved = support / "mock-session"
            self.assertEqual(
                set(json.loads(saved.read_bytes())),
                {"COOKIE", "CONNECT_URL", "RESOLVE", "FINGERPRINT"},
            )
            self.assertNotIn(b"dummy-password", saved.read_bytes())
            self.assertNotIn(b"123456", saved.read_bytes())
            signals = support / "signals"
            self.assertEqual(signals.read_text().strip(), "SIGHUP")

            def run(command, failure=""):
                return subprocess.run(
                    [sys.executable, "-c", code, command],
                    cwd=support,
                    env=dict(env, TEST_FAILURE=failure),
                    input=json.dumps(self.settings | {"port": str(port)}),
                    capture_output=True,
                    text=True,
                    timeout=8,
                    check=False,
                )

            self.assertEqual(run("status").stdout.strip(), "saved")
            failure = run("resume", "Network unavailable")
            self.assertNotEqual(failure.returncode, 0)
            self.assertTrue(saved.exists())
            if use_response:
                with subprocess.Popen(
                    [sys.executable, "-c", code, "resume"],
                    cwd=support,
                    env=env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    text=True,
                ) as session:
                    try:
                        session.stdin.write(
                            json.dumps(self.settings | {"port": str(port)}) + "\n"
                        )
                        session.stdin.close()
                        self.assertTrue(select.select([session.stdout], [], [], 6)[0])
                        self.assertEqual(session.stdout.readline(), "OK\n")
                        self.assertEqual(request("logout"), "SIGNED_OUT")
                        self.assertEqual(session.wait(timeout=5), 0)
                    finally:
                        if session.poll() is None:
                            session.kill()
            else:
                self.assertEqual(run("logout").stdout.strip(), "SIGNED_OUT")
            self.assertEqual(signals.read_text().splitlines(), ["SIGHUP", "SIGINT"])
            self.assertFalse(saved.exists())
            self.assertEqual(run("resume").stdout.strip(), "AUTH_REQUIRED")
            saved.write_text(
                json.dumps(
                    {
                        "COOKIE": "dummy-session",
                        "CONNECT_URL": "https://node.example.com/target",
                        "RESOLVE": "node.example.com:192.0.2.4",
                        "FINGERPRINT": "pin-sha256:dummy",
                    }
                )
            )
            self.assertEqual(
                run("resume", "HTTP/1.1 401 Unauthorized").stdout.strip(),
                "AUTH_REQUIRED",
            )
            self.assertEqual(run("status").stdout.strip(), "empty")
