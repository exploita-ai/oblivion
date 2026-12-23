"""Linux guest fixture: real tmux and native wrappers; no model calls.

Run in an isolated container with the guest files staged at their production
paths, UID1000, tmpfs /vault and synthetic native executables. A real VM remains
necessary to qualify systemd/cgroup shutdown and the attachment lifetime.
"""
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import termios
import time
import unittest


@unittest.skipUnless(sys.platform == "linux" and os.getuid() == 1000 and os.path.ismount("/vault"), "isolated UID1000 guest fixture required")
class Workspace(unittest.TestCase):
    def setUp(self):
        self.server = None

    def tearDown(self):
        if self.server:
            self.server.terminate()
            self.server.wait(timeout=5)

    def wait_socket(self, path, process):
        deadline = time.monotonic() + 5
        while not Path(path).is_socket():
            self.assertIsNone(process.poll())
            if time.monotonic() >= deadline:
                self.fail("fixture service was not ready")
            time.sleep(0.02)

    def test_native_wrapper_preserves_argv_cwd_and_status(self):
        arguments = ["--resume", "space ; $HOME", "", "à", "--"]
        result = subprocess.run(["/usr/bin/codex", *arguments], cwd="/vault/workspace/project", env={"PATH":"/usr/bin:/bin"}, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 23, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["argv"], arguments)
        self.assertEqual(report["cwd"], "/vault/workspace/project")
        self.assertEqual(report["home"], "/vault/home")
        self.assertEqual(report["config"], "/vault/config")
        self.assertEqual(report["telemetry"], "true")
        self.assertEqual(report["state"], "/vault/state")
        self.assertEqual(report["cache"], "/tmp/oblivion-cache")
        self.assertFalse(Path("/vault/home/.oblivion-history").exists())
        self.assertFalse(Path("/run/oblivion-history").exists())

    def test_client_outside_the_image_explains_that_an_offline_safe_cannot_download_it(self):
        result = subprocess.run(["/usr/bin/claude", "--version"], cwd="/vault/workspace", env={"PATH":"/usr/bin:/bin"}, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 69, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("This Safe is offline", result.stderr)

    def test_foreground_tmux_server_and_independent_shell_panes(self):
        self.server = subprocess.Popen(["/usr/lib/oblivion/guest/workspace-server.sh"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        endpoint = "/run/oblivion-workspace/tmux.sock"
        self.wait_socket(endpoint, self.server)
        command = ["/usr/bin/tmux", "-N", "-S", endpoint]
        subprocess.run([*command, "new-session", "-d", "-s", "workspace", "-c", "/vault/workspace", "/bin/bash", "-l"], check=True)
        subprocess.run([*command, "split-window", "-h", "-t", "workspace"], check=True)
        panes = subprocess.check_output([*command, "list-panes", "-t", "workspace", "-F", "#{pane_id}:#{pane_current_command}"], text=True).splitlines()
        self.assertEqual(len(panes), 2)
        self.assertTrue(all(pane.endswith(":bash") for pane in panes), panes)
        self.assertEqual(subprocess.check_output([*command, "show-option", "-gv", "default-command"], text=True).strip(), "/bin/bash -l")
        self.assertEqual(subprocess.check_output([*command, "show-option", "-gv", "history-limit"], text=True).strip(), "2000")
        self.assertEqual(subprocess.check_output([*command, "show-option", "-gv", "set-clipboard"], text=True).strip(), "off")
        self.server.terminate()
        self.server.wait(timeout=5)
        self.assertNotEqual(subprocess.run([*command, "list-sessions"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode, 0)
        self.server = None


    def test_tabs_and_buttons_answer_clicks_and_alt_keys_without_ctrl_b(self):
        self.server = subprocess.Popen(["/usr/lib/oblivion/guest/workspace-server.sh"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        endpoint = "/run/oblivion-workspace/tmux.sock"
        self.wait_socket(endpoint, self.server)
        command = ["/usr/bin/tmux", "-N", "-S", endpoint]
        environment = {"PATH": "/usr/bin:/bin", "TERM": "xterm-256color", "HOME": "/vault/home"}
        # An earlier test's server leaves its socket file: wait for this one.
        deadline = time.monotonic() + 5
        while subprocess.run([*command, "display-message", "-p", "#{pid}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            self.assertLess(time.monotonic(), deadline, "workspace server did not answer")
            time.sleep(0.05)
        subprocess.run([*command, "new-session", "-d", "-s", "workspace", "-x", "80", "-y", "24", "-c", "/vault/workspace", "/bin/sh"], check=True)
        pid, fd = pty.fork()
        if pid == 0:
            os.execve(command[0], [*command, "attach", "-t", "workspace"], environment)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))

        def pump(seconds):
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                if select.select([fd], [], [], 0.05)[0]:
                    os.read(fd, 65536)

        def press(data):
            os.write(fd, data)
            pump(0.5)

        def click(column):
            press(f"\x1b[<0;{column};24M\x1b[<0;{column};24m".encode())

        def windows():
            return subprocess.check_output([*command, "list-windows", "-t", "workspace", "-F", "#{window_index}:#{window_active}:#{window_panes}"], text=True).split()

        try:
            pump(1)
            self.assertEqual(windows(), ["1:1:1"])
            # The 25 columns of buttons end the status line: + New, Split, x Close.
            click(58)
            self.assertEqual(windows(), ["1:0:1", "2:1:1"])
            # Tab 1 follows the 11 columns of WORKSPACE.
            click(14)
            self.assertEqual(windows(), ["1:1:1", "2:0:1"])
            press(b"\x1bn")
            self.assertEqual(windows(), ["1:0:1", "2:0:1", "3:1:1"])
            press(b"\x1b[1;3D")
            self.assertEqual(windows(), ["1:0:1", "2:1:1", "3:0:1"])
            click(66)
            self.assertEqual(windows(), ["1:0:1", "2:1:2", "3:0:1"])
            click(75)
            press(b"n")
            self.assertEqual(windows(), ["1:0:1", "2:1:2", "3:0:1"])
            click(75)
            press(b"y")
            self.assertEqual(windows(), ["1:0:1", "2:1:1", "3:0:1"])
            self.assertEqual(subprocess.check_output([*command, "display-message", "-p", "-t", "workspace", "#{pane_current_path}"], text=True).strip(), "/vault/workspace")
        finally:
            os.close(fd)
            os.waitpid(pid, 0)


if __name__ == "__main__":
    unittest.main()
