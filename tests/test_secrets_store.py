# SPDX-License-Identifier: Apache-2.0
"""``secrets-store.sh`` run under stubbed ``age``, ``age-keygen``, ``stat`` and
``docker`` (plus a real-``age`` pty round trip that skips when ``age`` is absent and
fails under ``DOCKADE_REQUIRE_TOOLS``).
"""
from __future__ import annotations

import fcntl
import json
import os
import pty
import re
import select
import shutil
import stat
import subprocess
import tempfile
import termios
import unittest
from pathlib import Path

from _loader import load_control_plane

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "secrets-store.sh"
GIT_APP = (ROOT / "proxies" / "git" / "app.py").read_text()
_BASH = shutil.which("bash")

_AGE_STUB = """#!/usr/bin/env python3
import os, pathlib, sys

log_dir = pathlib.Path(os.environ["STUB_LOG"])
idx = len(list(log_dir.glob("age-*.json")))
args = sys.argv[1:]
stdin_data = sys.stdin.read()
import json
(log_dir / f"age-{idx:03d}.json").write_text(json.dumps({
    "args": args, "stdin": stdin_data,
}))

# Modes:
# -p -o <out>            encrypt identity with passphrase
# -r <rec> -o <out>      encrypt secret to recipient
# -d <identity.age>      decrypt identity to stdout
# -d -i - -o <out> <in>  decrypt secret file using stdin identity
if "-p" in args:
    if os.environ.get("STUB_FAIL_PASSPHRASE"):
        sys.stderr.write("age: passphrase cancelled\\n")
        sys.exit(1)
    out = args[args.index("-o") + 1]
    pathlib.Path(out).write_text("ENCRYPTED-ID\\n" + stdin_data)
elif "-r" in args:
    rec = args[args.index("-r") + 1]
    out = args[args.index("-o") + 1]
    if os.environ.get("STUB_FAIL_ENCRYPT"):
        pathlib.Path(out).write_text("age-encryption.org/v1\\n-> X2")
        sys.exit(1)
    pathlib.Path(out).write_text(
        f"age-encryption.org/v1\\n-> X25519 {rec}\\n--- mac\\n" + stdin_data
    )
elif "-d" in args:
    if "-i" in args:
        id_src = args[args.index("-i") + 1]
        if id_src != "-":
            sys.exit("expected -i -")
        out = args[args.index("-o") + 1]
        src = pathlib.Path(args[-1])
        fail_file = os.environ.get("STUB_FAIL_DECRYPT", "")
        if fail_file and src.name == fail_file:
            sys.stderr.write(f"age: bad ciphertext {src.name}\\n")
            sys.exit(1)
        body = src.read_text().split("--- mac\\n", 1)[-1]
        pathlib.Path(out).write_text(body)
    else:
        if os.environ.get("STUB_WRONG_PASS"):
            sys.stderr.write("age: incorrect passphrase\\n")
            sys.exit(1)
        src = pathlib.Path(args[-1])
        text = src.read_text()
        sys.stdout.write(text.split("ENCRYPTED-ID\\n", 1)[-1])
"""

_KEYGEN_STUB = """#!/usr/bin/env python3
import json, os, pathlib, sys
log_dir = pathlib.Path(os.environ["STUB_LOG"])
idx = len(list(log_dir.glob("keygen-*.json")))
args = sys.argv[1:]
(log_dir / f"keygen-{idx:03d}.json").write_text(json.dumps({"args": args}))
if os.environ.get("STUB_KEYGEN_FAIL"):
    sys.exit(1)
sys.stdout.write(
    "# created: 2026-12-09T00:00:00Z\\n"
    "# public key: age1stubrecipient000000000000000000000000000000000000000000000\\n"
    "AGE-SECRET-KEY-1STUBPRIVATEKEY000000000000000000000000000000000000000\\n"
)
"""

_STAT_STUB = """#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
if "-f" in args and "-c" in args and "%T" in args:
    target = args[-1]
    non_tmpfs = os.environ.get("STUB_NON_TMPFS", "")
    if non_tmpfs and target.startswith(non_tmpfs):
        print("ext4")
    elif os.environ.get("STUB_ALL_EXT4"):
        print("ext4")
    else:
        print("tmpfs")
    sys.exit(0)
os.execv("/usr/bin/stat", ["stat", *args])
"""

_DOCKER_STUB = """#!/usr/bin/env python3
import json, os, pathlib, sys
log_dir = pathlib.Path(os.environ["STUB_LOG"])
idx = len(list(log_dir.glob("docker-*.json")))
args = sys.argv[1:]
(log_dir / f"docker-{idx:03d}.json").write_text(json.dumps({
    "args": args,
    "epoch": os.environ.get("DOCKADE_SECRETS_EPOCH"),
    "mcp_secrets": os.environ.get("MCP_SECRETS"),
    "git_secrets": os.environ.get("GIT_SECRETS"),
}))
if args and args[0] == "info":
    sys.exit(1 if os.environ.get("STUB_DOCKER_DOWN") else 0)
if args and args[0] == "inspect":
    name = args[-1]
    states = json.loads(os.environ.get("STUB_CONTAINERS", "{}"))
    if name not in states:
        sys.exit(1)
    st, lbl = states[name]
    print(f"{st}|{lbl}")
    sys.exit(0)
if "up" in args and os.environ.get("STUB_COMPOSE_FAIL"):
    sys.exit(1)
"""


def _read_logs(log_dir: Path, prefix: str) -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted(log_dir.glob(f"{prefix}-*.json"))]


class _StoreRun(unittest.TestCase):
    """Runs ``secrets-store.sh`` under the stubs, in a scratch config home and runtime
    directory."""

    def setUp(self):
        if _BASH is None:
            self.fail("bash is not installed")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.config = self.root / "config"
        self.runtime = self.root / "runtime"
        self.runtime.mkdir(mode=0o700)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.logs = self.root / "logs"
        self.logs.mkdir()
        for name, body in (
            ("age", _AGE_STUB),
            ("age-keygen", _KEYGEN_STUB),
            ("stat", _STAT_STUB),
            ("docker", _DOCKER_STUB),
        ):
            p = self.bin / name
            p.write_text(body)
            p.chmod(0o755)
        self.store = self.config / "secrets-store"
        self.plain = self.config / "secrets"
        self.unlocked = self.runtime / "dockade" / "secrets"

    def run_cmd(self, *args: str, stdin_text: str | None = None,
                env_over: dict[str, str] | None = None,
                unset: tuple[str, ...] = ()) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.root / "home"),
            "DOCKADE_CONFIG_HOME": str(self.config),
            "XDG_RUNTIME_DIR": str(self.runtime),
            "STUB_LOG": str(self.logs),
        }
        env.update(env_over or {})
        for k in unset:
            env.pop(k, None)
        return subprocess.run(  # noqa: S603 (fixed test script + stubbed PATH)
            [_BASH, str(SCRIPT), *args],
            env=env,
            stdin=subprocess.DEVNULL if stdin_text is None else None,
            input=stdin_text,
            capture_output=True, text=True,
            timeout=30, check=False,
        )

    def _init_store(self) -> None:
        res = self.run_cmd("init")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class SecretsStoreTests(_StoreRun):
    """``secrets-store.sh`` init, set, unlock, check-unlocked and perm-check."""

    # ── init ────────────────────────────────────────────────────────────────

    def test_init_creates_layout_modes_imports_and_keeps_key_off_disk(self):
        self.plain.mkdir(parents=True, mode=0o700)
        (self.plain / "mcp-github.json").write_text('{"token":"ghp_stub"}\n')
        res = self.run_cmd("init")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(stat.S_IMODE(self.store.stat().st_mode), 0o700)
        for name in ("recipient", "identity.age", "mcp-github.json.age"):
            p = self.store / name
            self.assertTrue(p.exists(), name)
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600, name)
        keygen_logs = _read_logs(self.logs, "keygen")
        self.assertEqual(len(keygen_logs), 1)
        self.assertNotIn("-o", keygen_logs[0]["args"])
        age_logs = _read_logs(self.logs, "age")
        passphrase_call = next(c for c in age_logs if "-p" in c["args"])
        self.assertIn("AGE-SECRET-KEY-1STUBPRIVATEKEY", passphrase_call["stdin"])
        for c in age_logs:
            self.assertNotIn("AGE-SECRET-KEY-", " ".join(c["args"]))
        # No temp directory left beside the store.
        self.assertEqual(sorted(p.name for p in self.config.iterdir()),
                         ["secrets", "secrets-store"])

    def test_init_refuses_existing_store_and_failed_passphrase_leaves_none(self):
        res = self.run_cmd("init", env_over={"STUB_FAIL_PASSPHRASE": "1"})
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(self.store.exists())
        self.assertEqual(list(self.config.glob(".secrets-store.*")), [])
        self._init_store()
        again = self.run_cmd("init")
        self.assertNotEqual(again.returncode, 0)
        self.assertIn("already exists", again.stderr)

    def test_init_refuses_dangling_symlink_store_and_invalid_import_name(self):
        # Dangling symlink in place of secrets-store/ is refused.
        self.store.parent.mkdir(parents=True, exist_ok=True)
        self.store.symlink_to(self.root / "missing-target")
        res = self.run_cmd("init")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("already exists", res.stderr)
        self.store.unlink()

        # Plaintext file whose basename violates policy._SERVER_RE stops init cleanly.
        self.plain.mkdir(parents=True, mode=0o700)
        (self.plain / "Bad_Name.json").write_text('{"token":"x"}\n')
        res = self.run_cmd("init")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Bad_Name", res.stderr)
        self.assertFalse(self.store.exists())

    def test_missing_age_names_the_package(self):
        # PATH containing standard tools except age/age-keygen.
        no_age_bin = self.root / "no-age-bin"
        no_age_bin.mkdir()
        for tool in ("bash", "mkdir", "chmod", "mktemp", "rm", "mv", "tr", "cat", "sed",
                     "basename", "dirname", "python3", "stat", "find"):
            found = shutil.which(tool)
            if found:
                (no_age_bin / tool).symlink_to(found)
        res = self.run_cmd("init", env_over={"PATH": str(no_age_bin)})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("age", res.stderr.lower())

    # ── set ─────────────────────────────────────────────────────────────────

    def test_set_server_names_match_policy_regex(self):
        cp = load_control_plane()
        self._init_store()
        cases = ("a", "mcp-github", "s1", "a" * 63, "", "-a", "a-", "A", "a_b", "a" * 64,
                 "../x", "a/b")
        for name in cases:
            with self.subTest(name=name):
                valid = cp.policy._SERVER_RE.fullmatch(name) is not None
                res = self.run_cmd("set", name, stdin_text='{"token":"x"}')
                if valid:
                    self.assertEqual(res.returncode, 0, res.stderr)
                else:
                    self.assertNotEqual(res.returncode, 0)

    def test_set_refuses_non_object_json(self):
        self._init_store()
        for bad in ("", "[]", '"str"', "42", "null", "{bad"):
            with self.subTest(bad=bad):
                res = self.run_cmd("set", "mcp-github", stdin_text=bad)
                self.assertNotEqual(res.returncode, 0)
        self.assertFalse((self.store / "mcp-github.json.age").exists())

    def test_set_writes_store_when_locked_and_both_via_rename_when_unlocked(self):
        self._init_store()
        res = self.run_cmd("set", "mcp-github", stdin_text='{"token":"v1"}')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.store / "mcp-github.json.age").exists())
        self.assertFalse(self.unlocked.exists())
        # No passphrase prompt (`-p` or `-d`).
        for c in _read_logs(self.logs, "age"):
            if "-r" in c["args"]:
                self.assertNotIn("-p", c["args"])

        # Locked (dir exists on tmpfs without .dockade-epoch): set writes store only.
        self.unlocked.mkdir(parents=True, mode=0o700)
        self.assertEqual(self.run_cmd("set", "mcp-github", stdin_text='{"token":"v1b"}').returncode, 0)
        self.assertFalse((self.unlocked / "mcp-github.json").exists())

        # Unlock, then rotate with `set`: both files updated atomically, no temp files left.
        self.assertEqual(self.run_cmd("unlock").returncode, 0)
        self.assertEqual(self.run_cmd("set", "mcp-github", stdin_text='{"token":"v2"}').returncode, 0)
        self.assertEqual(json.loads((self.unlocked / "mcp-github.json").read_text()), {"token": "v2"})
        self.assertEqual(stat.S_IMODE((self.unlocked / "mcp-github.json").stat().st_mode), 0o600)
        self.assertEqual(list(self.store.glob(".*")), [])
        self.assertEqual([p.name for p in self.unlocked.iterdir() if p.name.startswith(".mcp")], [])

    # ── unlock ──────────────────────────────────────────────────────────────

    def test_unlock_refuses_unset_or_non_tmpfs_runtime_dir_naming_fix(self):
        self._init_store()
        for label, extra, unset in (
            ("unset", None, ("XDG_RUNTIME_DIR",)),
            ("non-tmpfs", {"STUB_ALL_EXT4": "1"}, ()),
        ):
            with self.subTest(label=label):
                res = self.run_cmd("unlock", env_over=extra, unset=unset)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("/etc/wsl.conf", res.stderr)
                self.assertFalse(self.unlocked.exists())

    def test_unlock_preserves_inode_and_epoch_on_existing_dir_and_passes_identity_on_stdin(self):
        self._init_store()
        self.assertEqual(self.run_cmd("set", "mcp-github", stdin_text='{"token":"t1"}').returncode, 0)
        res1 = self.run_cmd("unlock")
        self.assertEqual(res1.returncode, 0, res1.stderr)
        self.assertEqual(stat.S_IMODE(self.unlocked.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.unlocked / "mcp-github.json").stat().st_mode), 0o600)
        inode1 = self.unlocked.stat().st_ino
        epoch1 = (self.unlocked / ".dockade-epoch").read_text().strip()
        self.assertTrue(epoch1)

        # Second unlock keeps the directory inode and epoch.
        res2 = self.run_cmd("unlock")
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertEqual(self.unlocked.stat().st_ino, inode1)
        self.assertEqual((self.unlocked / ".dockade-epoch").read_text().strip(), epoch1)

        # Every decrypt call used `-i -`, wrote to a temp path, and kept identity off argv.
        decrypts = [c for c in _read_logs(self.logs, "age") if "-d" in c["args"] and "-i" in c["args"]]
        self.assertTrue(decrypts)
        for c in decrypts:
            self.assertEqual(c["args"][c["args"].index("-i") + 1], "-")
            self.assertIn(".mcp-github.json.", c["args"][c["args"].index("-o") + 1])
            self.assertIn("AGE-SECRET-KEY-1STUBPRIVATEKEY", c["stdin"])
        for c in _read_logs(self.logs, "age"):
            self.assertNotIn("AGE-SECRET-KEY-", " ".join(c["args"]))

    def test_unlock_wrong_passphrase_changes_nothing(self):
        self._init_store()
        self.assertEqual(self.run_cmd("set", "mcp-github", stdin_text='{"token":"t1"}').returncode, 0)
        res = self.run_cmd("unlock", env_over={"STUB_WRONG_PASS": "1"})
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(self.unlocked.exists())

    def test_unlock_refuses_scrypt_stanza_before_any_prompt(self):
        self._init_store()
        bad_headers = (
            ("scrypt", "age-encryption.org/v1\n-> scrypt G8/d 18\n--- mac\npayload\n"),
            ("non-v1", "wrong-version/v1\n-> X25519 stub\n--- mac\npayload\n"),
            ("truncated", "age-encryption.org/v1\n-> X25519 stub\n"),
            ("no-x25519", "age-encryption.org/v1\n--- mac\npayload\n"),
        )
        for kind, content in bad_headers:
            with self.subTest(kind=kind):
                bad = self.store / "planted.json.age"
                bad.write_text(content)
                for p in self.logs.glob("*.json"):
                    p.unlink()
                res = self.run_cmd("unlock")
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("planted.json.age", res.stderr)
                # No age invocation (never prompted for identity passphrase).
                self.assertEqual(_read_logs(self.logs, "age"), [])
                bad.unlink()

    def test_unlock_refuses_symlinked_unlocked_dir(self):
        self._init_store()
        real_dir = self.runtime / "real-target"
        real_dir.mkdir(mode=0o700)
        self.unlocked.parent.mkdir(parents=True, mode=0o700)
        self.unlocked.symlink_to(real_dir)
        res = self.run_cmd("unlock")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("not a tmpfs directory", res.stderr)

    def test_unlock_keeps_stray_tmpfs_file_and_leaves_bad_decrypt_absent(self):
        self._init_store()
        self.assertEqual(self.run_cmd("set", "mcp-github", stdin_text='{"token":"ok"}').returncode, 0)
        self.assertEqual(self.run_cmd("set", "mcp-bad", stdin_text='{"token":"bad"}').returncode, 0)
        self.unlocked.mkdir(parents=True, mode=0o700)
        (self.unlocked / "hand-placed.json").write_text('{"token":"manual"}\n')
        (self.unlocked / "mcp-bad.json").write_text('{"token":"stale"}\n')
        res = self.run_cmd("unlock", env_over={"STUB_FAIL_DECRYPT": "mcp-bad.json.age"})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("mcp-bad.json.age", res.stderr)
        self.assertFalse((self.unlocked / "mcp-bad.json").exists())
        self.assertTrue((self.unlocked / "mcp-github.json").exists())
        self.assertTrue((self.unlocked / ".dockade-epoch").exists())
        self.assertTrue((self.unlocked / "hand-placed.json").exists())
        self.assertIn("hand-placed.json", res.stderr)

    # ── container reconciliation ────────────────────────────────────────────

    def test_unlock_container_reconciliation(self):
        self._init_store()
        # First unlock writes the epoch we can feed into stub container labels.
        self.assertEqual(self.run_cmd("unlock").returncode, 0)
        epoch = (self.unlocked / ".dockade-epoch").read_text().strip()

        def unlock_with(containers: dict, extra=None):
            for p in self.logs.glob("docker-*.json"):
                p.unlink()
            env = {"STUB_CONTAINERS": json.dumps(containers)}
            env.update(extra or {})
            res = self.run_cmd("unlock", env_over=env)
            return res, _read_logs(self.logs, "docker")

        # 1. Running with current epoch: nothing recreated.
        res, calls = unlock_with({"tool-gateway": ["running", epoch],
                                  "tasks": ["running", epoch]})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([c for c in calls if "up" in c["args"]], [])

        # 2. Stopped, old epoch, or missing label: recreated (tasks always with tasks-ui).
        for label, states in (
            ("stopped", {"tool-gateway": ["exited", epoch], "tasks": ["exited", epoch]}),
            ("old-epoch", {"tool-gateway": ["running", "old"], "tasks": ["running", "old"]}),
            ("no-label", {"tool-gateway": ["running", ""], "tasks": ["running", ""]}),
        ):
            with self.subTest(label=label):
                res, calls = unlock_with(states)
                self.assertEqual(res.returncode, 0, res.stderr)
                ups = [c for c in calls if "up" in c["args"]]
                self.assertEqual(len(ups), 2)
                self.assertEqual(ups[0]["epoch"], epoch)
                self.assertIn("tool-gateway", ups[0]["args"])
                self.assertIn("--force-recreate", ups[0]["args"])
                self.assertIn("--profile", ups[1]["args"])
                self.assertEqual(ups[1]["args"][-2:], ["tasks", "tasks-ui"])

        # 3. Absent containers: skipped.
        res, calls = unlock_with({})
        self.assertEqual(res.returncode, 0)
        self.assertEqual([c for c in calls if "up" in c["args"]], [])

        # 4. Docker unreachable: files still written, non-zero exit naming check undone.
        res, _ = unlock_with({}, extra={"STUB_DOCKER_DOWN": "1"})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Docker is unreachable", res.stderr)


class GitTokenStoreTests(_StoreRun):
    """The git service's tokens in the same store: ``git/`` at rest, and a tmpfs of
    their own that no MCP credential enters and no git token leaves."""

    def setUp(self):
        super().setUp()
        self.git_store = self.store / "git"
        self.git_plain = self.config / "git-secrets"
        self.git_unlocked = self.runtime / "dockade" / "git-secrets"

    def git_set(self, owner="acme", kind="read", line="invented-token\n", **kwargs):
        return self.run_cmd("git-set", owner, kind, stdin_text=line, **kwargs)

    def ok(self, res):
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res

    @staticmethod
    def names(path: Path) -> list[str]:
        return sorted(p.name for p in path.iterdir())

    def old_store(self) -> None:
        """A store as made before it held git tokens."""
        self._init_store()
        self.git_store.rmdir()

    # ── init ────────────────────────────────────────────────────────────────

    def test_init_imports_git_tokens_into_their_own_directory(self):
        self.git_plain.mkdir(parents=True)
        for name in ("acme.read", "acme.write", "notes.txt", "Bad.json"):
            (self.git_plain / name).write_text(f"token-of-{name}\n")
            (self.git_plain / name).chmod(0o644)
        res = self.ok(self.run_cmd("init"))
        self.assertEqual(stat.S_IMODE(self.git_store.stat().st_mode), 0o700)
        self.assertEqual(self.names(self.git_store), ["acme.read.age", "acme.write.age"])
        for name in ("acme.read", "acme.write"):
            stored = self.git_store / f"{name}.age"
            self.assertEqual(stat.S_IMODE(stored.stat().st_mode), 0o600)
            self.assertTrue(stored.read_text().endswith(f"--- mac\ntoken-of-{name}\n"))
        # None at the root, whose files unlock into the gateway's directory.
        self.assertEqual(self.names(self.store), ["git", "identity.age", "recipient"])
        self.assertIn(str(self.git_plain), res.stdout.splitlines()[-1])

    def test_init_refuses_a_git_token_of_an_invalid_owner_naming_the_file(self):
        self.git_plain.mkdir(parents=True)
        for name in ("Acme.read", "ac_me.write"):
            with self.subTest(name=name):
                bad = self.git_plain / name
                bad.write_text("invented-token\n")
                res = self.run_cmd("init")
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(str(bad), res.stderr)
                self.assertFalse(self.store.exists())
                self.assertEqual(self.names(self.config), ["git-secrets"])
                bad.unlink()

    def test_init_holds_a_git_token_to_the_services_shape(self):
        self.git_plain.mkdir(parents=True)
        token = self.git_plain / "acme.read"
        for label, content in (("empty", b""), ("blank", b" \n\t\n"),
                               ("two lines", b"invented-one\ninvented-two\n"),
                               ("inner space", b"invented one\n"),
                               ("NUL", b"invented\0one\n")):
            with self.subTest(label):
                token.write_bytes(content)
                res = self.run_cmd("init")
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(str(token), res.stderr)
                self.assertNotIn("invented", res.stdout + res.stderr)
                self.assertNotIn("imported", res.stdout)
                self.assertEqual(self.names(self.config), ["git-secrets"])
        # Surrounding whitespace the service strips, so the file works: stored without.
        token.write_bytes(b"\n \tinvented-token \r\n\n")
        self.ok(self.run_cmd("init"))
        self.assertTrue((self.git_store / "acme.read.age").read_text()
                        .endswith("--- mac\ninvented-token\n"))

    # ── git-set ─────────────────────────────────────────────────────────────

    def test_the_owner_and_token_rules_are_the_git_services(self):
        script = SCRIPT.read_text()
        owner = re.search(r'_REPO_OWNER_RE = re\.compile\(r"([^"]+)"\)', GIT_APP).group(1)
        self.assertIn(f"=~ ^{owner}$ ]]", script)
        # Read rather than run: no locale whose ranges differ need be installed.
        for check in ("valid_git_owner", "valid_git_token"):
            self.assertIn(f"\n{check}() {{\n    local LC_ALL=C\n", script)
        self._init_store()
        shape = re.search(r'fullmatch\(r"([^"]+)", token\)', GIT_APP).group(1)
        # Every byte class at its edges, one per line of the service's own rule.
        for token in ("!", "~", "a" * 1024, "", " ", "a b", " a", "a\tb", "a\0b", "a\x7f", "\u00e9",
                      "a\nb", "a" * 1025):
            with self.subTest(token=token[:8], length=len(token)):
                res = self.git_set(line=token + "\n", env_over={"LANG": "C.UTF-8"})
                self.assertEqual(res.returncode == 0,
                                 re.fullmatch(shape, token) is not None, res.stderr)
        for name in ("a", "-", "0-9", "a" * 39, "", "a" * 40, "Acme", "a.b", "a_b",
                     "../x", "a/b", "a\n"):
            with self.subTest(owner=name):
                res = self.git_set(owner=name)
                self.assertEqual(res.returncode == 0,
                                 re.fullmatch(owner, name) is not None, res.stderr)

    def test_git_set_refusals_write_nothing(self):
        res = self.git_set()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("make secrets-init", res.stderr)
        self.assertFalse(self.config.exists())
        self.old_store()
        self.ok(self.run_cmd("unlock"))
        for label, kwargs in (("owner", {"owner": "Acme"}), ("no kind", {"kind": ""}),
                              ("kind", {"kind": "admin"}), ("token", {"line": "a b\n"})):
            with self.subTest(label):
                self.assertNotEqual(self.git_set(**kwargs).returncode, 0)
                self.assertFalse(self.git_store.exists())
                self.assertEqual(self.names(self.git_unlocked), [".dockade-epoch"])
        (self.store / "recipient").write_text("\n")
        res = self.git_set()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("recipient is empty", res.stderr)
        self.assertFalse(self.git_store.exists())

    def test_git_set_writes_the_store_when_locked_and_both_when_unlocked(self):
        self._init_store()
        # A CRLF file's token is stored as the service would read it.
        self.ok(self.git_set(line="first\r\n"))
        stored = self.git_store / "acme.read.age"
        self.assertEqual(stat.S_IMODE(stored.stat().st_mode), 0o600)
        self.assertTrue(stored.read_text().endswith("--- mac\nfirst\n"))
        self.assertFalse(self.git_unlocked.exists())
        # On tmpfs but with no epoch is locked still.
        self.git_unlocked.mkdir(parents=True, mode=0o700)
        self.ok(self.git_set(line="second\n"))
        self.assertEqual(self.names(self.git_unlocked), [])

        self.ok(self.run_cmd("unlock"))
        token = self.git_unlocked / "acme.read"
        self.assertEqual(token.read_text(), "second\n")
        inodes = stored.stat().st_ino, token.stat().st_ino
        # Held open, so a file renamed over them cannot be given their inodes back.
        with stored.open(), token.open():
            self.ok(self.git_set(line="third\n"))
            self.assertNotEqual(stored.stat().st_ino, inodes[0])
            self.assertNotEqual(token.stat().st_ino, inodes[1])
        self.assertEqual(token.read_text(), "third\n")
        self.assertEqual(stat.S_IMODE(token.stat().st_mode), 0o600)
        self.ok(self.git_set(kind="write", line="fourth\n"))
        self.assertEqual((self.git_unlocked / "acme.write").read_text(), "fourth\n")
        self.assertEqual(self.names(self.git_store), ["acme.read.age", "acme.write.age"])
        self.assertEqual(self.names(self.git_unlocked),
                         [".dockade-epoch", "acme.read", "acme.write"])
        # Never the gateway's directory, nor a passphrase prompt.
        self.assertEqual(self.names(self.unlocked), [".dockade-epoch"])
        for call in _read_logs(self.logs, "age"):
            if "-r" in call["args"]:
                self.assertNotIn("-p", call["args"])

    def test_a_failed_git_set_leaves_the_old_token_and_no_other_file(self):
        self._init_store()
        self.ok(self.git_set(line="old-token\n"))
        self.ok(self.run_cmd("unlock"))
        stored = self.git_store / "acme.read.age"
        token = self.git_unlocked / "acme.read"

        def unchanged() -> None:
            self.assertEqual(token.read_text(), "old-token\n")
            self.assertEqual(self.names(self.git_store), ["acme.read.age"])
            self.assertEqual(self.names(self.git_unlocked), [".dockade-epoch", "acme.read"])
        before = stored.read_bytes()
        res = self.git_set(line="new-token\n", env_over={"STUB_FAIL_ENCRYPT": "1"})
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(stored.read_bytes(), before)
        unchanged()
        # Failing at the tmpfs copy, whose leftover would be the token in clear.
        (self.bin / "mv").write_text(
            f'#!/bin/sh\n[ "$2" != "{token}" ] || exit 1\nexec {shutil.which("mv")} "$@"\n')
        (self.bin / "mv").chmod(0o755)
        self.assertNotEqual(self.git_set(line="new-token\n").returncode, 0)
        self.assertIn("new-token", stored.read_text())
        unchanged()

    def test_git_set_writes_to_the_directory_it_is_given(self):
        self._init_store()
        self.ok(self.run_cmd("unlock"))
        given = self.runtime / "given"
        given.mkdir()
        (given / ".dockade-epoch").write_text("ep\n")
        self.ok(self.git_set(env_over={"GIT_SECRETS": str(given)}))
        self.assertTrue((given / "acme.read").exists())
        self.assertFalse((self.git_unlocked / "acme.read").exists())

    def test_a_store_without_git_tokens_takes_them(self):
        self.old_store()
        self.assertEqual(self.ok(self.run_cmd("unlock")).stderr, "")
        self.assertEqual(self.names(self.git_unlocked), [".dockade-epoch"])
        self.ok(self.git_set())
        self.assertEqual(stat.S_IMODE(self.git_store.stat().st_mode), 0o700)
        self.assertTrue((self.git_unlocked / "acme.read").exists())
        res = self.ok(self.run_cmd("perm-check", env_over={
            "MCP_SECRETS": str(self.unlocked), "GIT_SECRETS": str(self.git_unlocked)}))
        self.assertEqual(res.stdout + res.stderr, "")

    # ── unlock ──────────────────────────────────────────────────────────────

    def test_unlock_keeps_the_two_directories_apart_under_one_epoch(self):
        self._init_store()
        self.ok(self.run_cmd("set", "mcp-github", stdin_text='{"token":"x"}'))
        for kind in ("read", "write"):
            self.ok(self.git_set(kind=kind, line=f"{kind}-token\n"))
        self.ok(self.run_cmd("unlock"))
        self.assertEqual(self.names(self.unlocked), [".dockade-epoch", "mcp-github.json"])
        self.assertEqual(self.names(self.git_unlocked),
                         [".dockade-epoch", "acme.read", "acme.write"])
        self.assertEqual(stat.S_IMODE(self.git_unlocked.stat().st_mode), 0o700)
        for kind in ("read", "write"):
            token = self.git_unlocked / f"acme.{kind}"
            self.assertEqual(token.read_text(), f"{kind}-token\n")
            self.assertEqual(stat.S_IMODE(token.stat().st_mode), 0o600)
        epoch = self.unlocked / ".dockade-epoch"
        git_epoch = self.git_unlocked / ".dockade-epoch"
        self.assertTrue(epoch.read_text().strip())
        self.assertEqual(git_epoch.read_text(), epoch.read_text())
        # A differing one is brought to the gateway's; the directory is kept.
        before, inode = epoch.read_text(), self.git_unlocked.stat().st_ino
        git_epoch.write_text("another\n")
        self.git_unlocked.chmod(0o755)
        self.ok(self.run_cmd("unlock"))
        self.assertEqual((epoch.read_text(), git_epoch.read_text()), (before, before))
        self.assertEqual(stat.S_IMODE(git_epoch.stat().st_mode), 0o600)
        self.assertEqual(self.git_unlocked.stat().st_ino, inode)
        self.assertEqual(stat.S_IMODE(self.git_unlocked.stat().st_mode), 0o700)

    def test_unlock_refuses_a_planted_git_file_before_any_prompt(self):
        self._init_store()
        (self.git_store / "acme.read.age").write_text(
            "age-encryption.org/v1\n-> scrypt G8/d 18\n--- mac\npayload\n")
        for log in self.logs.glob("*.json"):
            log.unlink()
        res = self.run_cmd("unlock")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("acme.read.age", res.stderr)
        self.assertEqual(_read_logs(self.logs, "age"), [])
        self.assertFalse(self.git_unlocked.exists())

    def test_unlock_refuses_a_git_directory_that_is_no_tmpfs_of_its_own(self):
        self._init_store()
        self.ok(self.git_set())
        elsewhere = self.runtime / "elsewhere"
        elsewhere.mkdir()
        self.git_unlocked.parent.mkdir(mode=0o700)
        self.git_unlocked.symlink_to(elsewhere)
        res = self.run_cmd("unlock")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(f"{self.git_unlocked} is not a tmpfs directory", res.stderr)
        self.assertEqual(self.names(elsewhere), [])
        elsewhere.rmdir()
        res = self.run_cmd("unlock")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(f"{self.git_unlocked} is not a tmpfs directory", res.stderr)
        self.git_unlocked.unlink()
        non_tmpfs = {"STUB_NON_TMPFS": str(self.git_unlocked)}
        for made in (False, True):
            with self.subTest(made=made):
                self.assertEqual(self.git_unlocked.exists(), made)
                res = self.run_cmd("unlock", env_over=non_tmpfs)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(f"{self.git_unlocked} is not", res.stderr)
                self.assertEqual(self.names(self.git_unlocked), [])
        self.git_unlocked.rmdir()
        self.git_unlocked.write_text("")
        res = self.run_cmd("unlock")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(f"{self.git_unlocked} is not a tmpfs directory", res.stderr)

    def test_unlock_warns_on_a_stray_git_token_and_leaves_a_bad_one_absent(self):
        self._init_store()
        for owner in ("acme", "widgets"):
            self.ok(self.git_set(owner=owner))
        self.ok(self.run_cmd("unlock"))
        for name in ("stray.read", "stray.write"):
            (self.git_unlocked / name).write_text("by-hand\n")
        res = self.run_cmd("unlock", env_over={"STUB_FAIL_DECRYPT": "widgets.read.age"})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("widgets.read.age", res.stderr)
        self.assertEqual(self.names(self.git_unlocked),
                         [".dockade-epoch", "acme.read", "stray.read", "stray.write"])
        self.assertEqual([line.split()[1] for line in res.stderr.splitlines()
                          if line.startswith("WARNING")],
                         [str(self.git_unlocked / n) for n in ("stray.read", "stray.write")])
        self.assertIn("make git-token-set", res.stderr)

    def test_unlock_reconciles_the_git_service(self):
        self._init_store()
        self.ok(self.run_cmd("unlock"))
        epoch = (self.unlocked / ".dockade-epoch").read_text().strip()

        def ups(status: str, label: str, code: int = 0, **extra: str) -> list[dict]:
            for log in self.logs.glob("docker-*.json"):
                log.unlink()
            res = self.run_cmd("unlock", env_over={"STUB_CONTAINERS": json.dumps(
                {"git-service": [status, label]}), **extra})
            self.assertEqual(res.returncode, code, res.stderr)
            return [c for c in _read_logs(self.logs, "docker") if "up" in c["args"]]
        self.assertEqual(ups("running", epoch), [])
        for label, state in (("stopped", ("exited", epoch)), ("stale", ("running", "old")),
                             ("unlabelled", ("running", ""))):
            with self.subTest(label):
                calls = ups(*state)
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0]["args"][-5:], [
                    "up", "-d", "--no-deps", "--force-recreate", "git-service"])
                self.assertNotIn("--profile", calls[0]["args"])
                self.assertEqual(calls[0]["epoch"], epoch)
                self.assertEqual(calls[0]["git_secrets"], str(self.git_unlocked))
                self.assertEqual(calls[0]["mcp_secrets"], str(self.unlocked))
        # A current label on a container whose directory this unlock had to make again.
        shutil.rmtree(self.git_unlocked)
        self.assertEqual(len(ups("running", epoch)), 1)
        self.assertEqual(ups("running", epoch), [])
        self.assertEqual(len(ups("exited", epoch, 1, STUB_COMPOSE_FAIL="1")), 1)

    def test_a_git_directory_made_again_recreates_no_other_container(self):
        self._init_store()
        self.ok(self.run_cmd("unlock"))
        epoch = (self.unlocked / ".dockade-epoch").read_text().strip()
        shutil.rmtree(self.git_unlocked)
        self.ok(self.run_cmd("unlock", env_over={"STUB_CONTAINERS": json.dumps(
            {"tool-gateway": ["running", epoch], "tasks": ["running", epoch]})}))
        self.assertEqual([c for c in _read_logs(self.logs, "docker") if "up" in c["args"]],
                         [])

    # ── check-unlocked, perm-check ──────────────────────────────────────────

    def test_check_unlocked_answers_for_the_directory_given(self):
        self._init_store()
        self.ok(self.run_cmd("unlock"))
        (self.git_unlocked / ".dockade-epoch").unlink()
        self.ok(self.run_cmd("check-unlocked", str(self.unlocked)))
        link = self.runtime / "link"
        link.symlink_to(self.unlocked)
        for args in ((str(self.git_unlocked),), (str(link),), ("",), ()):
            with self.subTest(args=args):
                res = self.run_cmd("check-unlocked", *args,
                                   env_over={"MCP_SECRETS": str(self.unlocked)})
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("make secrets-unlock", res.stderr)

    def test_perm_check_covers_the_git_tokens(self):
        self._init_store()
        for kind in ("read", "write"):
            self.ok(self.git_set(kind=kind))
        self.ok(self.run_cmd("unlock"))
        env = {"MCP_SECRETS": str(self.unlocked), "GIT_SECRETS": str(self.git_unlocked)}

        def lines() -> list[str]:
            res = self.ok(self.run_cmd("perm-check", env_over=env))
            self.assertEqual(res.stderr, "")
            return res.stdout.splitlines()
        self.assertEqual(lines(), [])
        self.assertEqual(self.ok(self.run_cmd("perm-check")).stdout, "")
        loose = [self.git_store, self.git_store / "acme.read.age",
                 self.git_store / "acme.write.age"]
        for path in loose:
            path.chmod(path.stat().st_mode | 0o040)
        self.assertEqual(lines(), [
            f"WARNING: {path} is group/world-readable — chmod 600 (700 for the dir)."
            for path in loose])
        for path in loose:
            path.chmod(path.stat().st_mode & 0o700)
        self.git_plain.mkdir()
        for name in ("acme.read", "acme.write", "widgets.read", "widgets.write", "notes"):
            (self.git_plain / name).write_text("invented-token\n")
        for name in ("stray.read", "stray.write"):
            (self.git_unlocked / name).write_text("by-hand\n")
        plain = f"WARNING: plaintext git token {self.git_plain}/"
        store_it = (f" sits beside {self.store}, which does not hold it — store it with "
                    "'make git-token-set', then remove it.")
        self.assertEqual(lines(), [
            f"{plain}acme.read sits beside {self.store} — remove it once verified.",
            f"{plain}widgets.read{store_it}",
            f"{plain}acme.write sits beside {self.store} — remove it once verified.",
            f"{plain}widgets.write{store_it}",
            *(f"WARNING: {self.git_unlocked}/stray.{kind} in unlocked secrets has no "
              f"stray.{kind}.age in {self.git_store}." for kind in ("read", "write"))])
        # With no store the plaintext directory is where they belong.
        shutil.rmtree(self.store)
        self.assertEqual(lines(), [])


class RealAgeRoundTripTests(unittest.TestCase):
    """Real ``age`` + ``age-keygen`` pty round trip (skips if ``age`` is absent,
    fails under ``DOCKADE_REQUIRE_TOOLS``)."""

    @staticmethod
    def _run_pty(cmd: list[str], env: dict[str, str], responses: list[str]) -> tuple[int, str]:
        master, slave = pty.openpty()

        def attach_tty() -> None:
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        proc = subprocess.Popen(  # noqa: S603 (fixed test command)
            cmd, env=env, stdin=slave, stdout=slave, stderr=slave,
            close_fds=True, preexec_fn=attach_tty,
        )
        os.close(slave)
        out = bytearray()
        idx = 0
        sent_at = 0
        while True:
            r, _, _ = select.select([master], [], [], 10)
            if not r:
                break
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            out.extend(chunk)
            text = bytes(out[sent_at:]).decode("utf-8", errors="replace")
            if idx < len(responses) and text.rstrip().endswith(":"):
                os.write(master, (responses[idx] + "\n").encode())
                idx += 1
                sent_at = len(out)
        os.close(master)
        return proc.wait(timeout=15), out.decode("utf-8", errors="replace")

    def test_real_age_pty_round_trip(self):
        if shutil.which("age") is None or shutil.which("age-keygen") is None:
            if os.environ.get("DOCKADE_REQUIRE_TOOLS"):
                self.fail("age/age-keygen is not installed and DOCKADE_REQUIRE_TOOLS is set")
            self.skipTest("age is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            config = root / "config"
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            logs = root / "logs"
            logs.mkdir()
            (bin_dir / "stat").write_text(_STAT_STUB)
            (bin_dir / "stat").chmod(0o755)
            (bin_dir / "docker").write_text(_DOCKER_STUB)
            (bin_dir / "docker").chmod(0o755)
            env = {
                "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                "HOME": str(root / "home"),
                "DOCKADE_CONFIG_HOME": str(config),
                "XDG_RUNTIME_DIR": str(runtime),
                "STUB_LOG": str(logs),
            }
            rc, out = self._run_pty([_BASH, str(SCRIPT), "init"], env, ["test-pass", "test-pass"])
            self.assertEqual(rc, 0, out)
            set_res = subprocess.run(  # noqa: S603 (fixed test command)
                [_BASH, str(SCRIPT), "set", "mcp-github"],
                env=env, input='{"token":"real-secret"}\n', capture_output=True, text=True, check=False,
            )
            self.assertEqual(set_res.returncode, 0, set_res.stderr)
            for kind in ("read", "write"):
                git_res = subprocess.run(  # noqa: S603 (fixed test command)
                    [_BASH, str(SCRIPT), "git-set", "acme", kind],
                    env=env, input=f"invented-{kind}\n", capture_output=True, text=True,
                    check=False,
                )
                self.assertEqual(git_res.returncode, 0, git_res.stderr)
                self.assertNotIn(b"invented", (config / "secrets-store" / "git" /
                                               f"acme.{kind}.age").read_bytes())
            rc, out = self._run_pty([_BASH, str(SCRIPT), "unlock"], env, ["wrong-pass"])
            self.assertNotEqual(rc, 0)
            self.assertFalse((runtime / "dockade" / "secrets").exists())
            rc, out = self._run_pty([_BASH, str(SCRIPT), "unlock"], env, ["test-pass"])
            self.assertEqual(rc, 0, out)
            self.assertEqual(
                json.loads((runtime / "dockade" / "secrets" / "mcp-github.json").read_text()),
                {"token": "real-secret"},
            )
            for kind in ("read", "write"):
                self.assertEqual((runtime / "dockade" / "git-secrets" /
                                  f"acme.{kind}").read_text(), f"invented-{kind}\n")
            # An scrypt-encrypted .json.age is refused before any prompt.
            plain_in = root / "bad.json"
            plain_in.write_text('{"token":"x"}\n')
            rc, out = self._run_pty(
                ["age", "-p", "-o", str(config / "secrets-store" / "bad.json.age"),
                 str(plain_in)],
                env, ["p", "p"],
            )
            self.assertEqual(rc, 0, out)
            res = subprocess.run(  # noqa: S603 (fixed test command)
                [_BASH, str(SCRIPT), "unlock"], env=env, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("bad.json.age", res.stderr)

    def test_real_age_round_trip_carries_expiry_through_unlock(self):
        if shutil.which("age") is None or shutil.which("age-keygen") is None:
            if os.environ.get("DOCKADE_REQUIRE_TOOLS"):
                self.fail("age/age-keygen is not installed and DOCKADE_REQUIRE_TOOLS is set")
            self.skipTest("age is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            config = root / "config"
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            logs = root / "logs"
            logs.mkdir()
            (bin_dir / "stat").write_text(_STAT_STUB)
            (bin_dir / "stat").chmod(0o755)
            (bin_dir / "docker").write_text(_DOCKER_STUB)
            (bin_dir / "docker").chmod(0o755)
            env = {
                "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                "HOME": str(root / "home"),
                "DOCKADE_CONFIG_HOME": str(config),
                "XDG_RUNTIME_DIR": str(runtime),
                "STUB_LOG": str(logs),
            }
            rc, out = self._run_pty([_BASH, str(SCRIPT), "init"], env, ["test-pass", "test-pass"])
            self.assertEqual(rc, 0, out)
            set_res = subprocess.run(  # noqa: S603 (fixed test command)
                [_BASH, str(SCRIPT), "set", "mcp-github"],
                env={**env, "IN": "2h"}, input='{"token":"real-secret"}\n',
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(set_res.returncode, 0, set_res.stderr)
            store_expiry = config / "secrets-store" / "mcp-github.expiry"
            self.assertTrue(store_expiry.exists())
            expected = json.loads(store_expiry.read_text())
            self.assertIn("expires_at", expected)
            self.assertTrue(expected["expires_at"].endswith("Z"))
            rc, out = self._run_pty([_BASH, str(SCRIPT), "unlock"], env, ["test-pass"])
            self.assertEqual(rc, 0, out)
            unlocked_expiry = runtime / "dockade" / "secrets" / "mcp-github.expiry"
            self.assertEqual(json.loads(unlocked_expiry.read_text()), expected)
            self.assertEqual(stat.S_IMODE(unlocked_expiry.stat().st_mode), 0o600)


class CredentialExpiryTests(SecretsStoreTests):
    """``secrets-store.sh expiry``, ``init`` import, ``unlock`` copy, and ``set``."""

    def test_expiry_plaintext_writes_record_and_refuses_missing_dir(self):
        # Missing directory refused, naming make secrets-dir.
        res = self.run_cmd("expiry", "mcp-github", env_over={"IN": "1h"})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("make secrets-dir", res.stderr)
        plain = self.config / "secrets"
        plain.mkdir(parents=True, mode=0o700)
        res = self.run_cmd("expiry", "mcp-github", env_over={"IN": "55m"})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("recorded mcp-github expiry:", res.stdout)
        self.assertIn("Z", res.stdout)
        rec_path = plain / "mcp-github.expiry"
        self.assertEqual(stat.S_IMODE(rec_path.stat().st_mode), 0o600)
        data = json.loads(rec_path.read_text())
        self.assertEqual(set(data), {"expires_at"})
        self.assertTrue(data["expires_at"].endswith("Z"))
        # Works with no secret file (type: none server).
        self.assertFalse((plain / "mcp-github.json").exists())

    def test_expiry_store_locked_and_unlocked(self):
        self.assertEqual(self.run_cmd("init").returncode, 0)
        # Locked: writes store only, not runtime.
        res = self.run_cmd("expiry", "mcp-acme", env_over={"IN": "1h"})
        self.assertEqual(res.returncode, 0, res.stderr)
        store_rec = self.store / "mcp-acme.expiry"
        unlocked_rec = self.runtime / "dockade" / "secrets" / "mcp-acme.expiry"
        self.assertTrue(store_rec.exists())
        self.assertFalse(unlocked_rec.exists())
        # Unlock copies it into tmpfs with 0600.
        self.assertEqual(self.run_cmd("unlock").returncode, 0)
        self.assertEqual(json.loads(unlocked_rec.read_text()), json.loads(store_rec.read_text()))
        self.assertEqual(stat.S_IMODE(unlocked_rec.stat().st_mode), 0o600)
        # Unlocked: writes both store and tmpfs.
        res = self.run_cmd("expiry", "mcp-acme", env_over={"IN": "2h"})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(unlocked_rec.read_text()), json.loads(store_rec.read_text()))

    def test_init_imports_expiry_files_and_validates_names(self):
        plain = self.config / "secrets"
        plain.mkdir(parents=True, mode=0o700)
        (plain / "mcp-acme.json").write_text('{"token":"abc"}\n')
        (plain / "mcp-acme.expiry").write_text('{"expires_at":"2099-01-01T00:00:00Z"}\n')
        res = self.run_cmd("init")
        self.assertEqual(res.returncode, 0, res.stderr)
        imported = self.store / "mcp-acme.expiry"
        self.assertEqual(json.loads(imported.read_text()),
                         {"expires_at": "2099-01-01T00:00:00Z"})
        self.assertEqual(stat.S_IMODE(imported.stat().st_mode), 0o600)

    def test_init_refuses_bad_expiry_filename(self):
        plain = self.config / "secrets"
        plain.mkdir(parents=True, mode=0o700)
        (plain / "BAD_NAME.expiry").write_text('{"expires_at":"2099-01-01T00:00:00Z"}\n')
        res = self.run_cmd("init")
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(self.store.exists())

    def test_clear_removes_every_copy(self):
        plain = self.config / "secrets"
        plain.mkdir(parents=True, mode=0o700)
        (plain / "mcp-acme.expiry").write_text('{"expires_at":"2099-01-01T00:00:00Z"}\n')
        self.assertEqual(self.run_cmd("init").returncode, 0)
        self.assertEqual(self.run_cmd("unlock").returncode, 0)
        unlocked_rec = self.runtime / "dockade" / "secrets" / "mcp-acme.expiry"
        self.assertTrue((self.store / "mcp-acme.expiry").exists())
        self.assertTrue(unlocked_rec.exists())
        self.assertTrue((plain / "mcp-acme.expiry").exists())
        res = self.run_cmd("expiry", "mcp-acme", env_over={"CLEAR": "1"})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse((self.store / "mcp-acme.expiry").exists())
        self.assertFalse(unlocked_rec.exists())
        self.assertFalse((plain / "mcp-acme.expiry").exists())
        # Plaintext clear too.
        shutil.rmtree(self.store)
        (plain / "mcp-acme.expiry").write_text('{"expires_at":"2099-01-01T00:00:00Z"}\n')
        res = self.run_cmd("expiry", "mcp-acme", env_over={"CLEAR": "1"})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse((plain / "mcp-acme.expiry").exists())

    def test_timestamp_formats_all_store_utc_rfc3339(self):
        plain = self.config / "secrets"
        plain.mkdir(parents=True, mode=0o700)
        # Offset stamp -> converted to UTC.
        res = self.run_cmd("expiry", "mcp-off",
                           env_over={"EXPIRES": "2099-06-15T14:30:00+02:00"})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads((plain / "mcp-off.expiry").read_text()),
                         {"expires_at": "2099-06-15T12:30:00Z"})
        # Naive stamp under non-UTC TZ -> read in that zone, converted to UTC.
        res = self.run_cmd("expiry", "mcp-naive",
                           env_over={"EXPIRES": "2099-06-15T14:30:00",
                                     "TZ": "America/New_York"})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads((plain / "mcp-naive.expiry").read_text()),
                         {"expires_at": "2099-06-15T18:30:00Z"})
        # Epoch seconds -> UTC.
        import datetime
        epoch_val = int(datetime.datetime(2099, 6, 15, 12, 30,
                                          tzinfo=datetime.timezone.utc).timestamp())
        res = self.run_cmd("expiry", "mcp-epoch", env_over={"EXPIRES": str(epoch_val)})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads((plain / "mcp-epoch.expiry").read_text()),
                         {"expires_at": "2099-06-15T12:30:00Z"})
        # Duration IN -> UTC.
        res = self.run_cmd("expiry", "mcp-in", env_over={"IN": "1h30m"})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("1h", res.stdout)
        self.assertRegex(json.loads((plain / "mcp-in.expiry").read_text())["expires_at"],
                         r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_invalid_inputs_refused_and_write_nothing(self):
        plain = self.config / "secrets"
        plain.mkdir(parents=True, mode=0o700)
        for label, server, env_over in (
            ("past", "mcp-a", {"EXPIRES": "2020-01-01T00:00:00Z"}),
            ("two-inputs", "mcp-a", {"EXPIRES": "2099-01-01T00:00:00Z", "IN": "1h"}),
            ("expires-and-clear", "mcp-a", {"EXPIRES": "2099-01-01T00:00:00Z", "CLEAR": "1"}),
            ("no-input", "mcp-a", {}),
            ("bad-clear", "mcp-a", {"CLEAR": "0"}),
            ("bad-in", "mcp-a", {"IN": "soon"}),
            ("zero-in", "mcp-a", {"IN": "0m"}),
            ("bad-expires", "mcp-a", {"EXPIRES": "not-a-date"}),
            ("bad-name", "../evil", {"IN": "1h"}),
        ):
            with self.subTest(label):
                res = self.run_cmd("expiry", server, env_over=env_over)
                self.assertNotEqual(res.returncode, 0, res.stdout)
                self.assertEqual(list(plain.glob("*.expiry")), [])

    def test_set_validates_expiry_before_storing_and_leaves_existing_without_it(self):
        self.assertEqual(self.run_cmd("init").returncode, 0)
        # Bad EXPIRES refuses and stores nothing.
        res = self.run_cmd("set", "mcp-a", stdin_text='{"token":"tok"}\n',
                           env_over={"EXPIRES": "2020-01-01T00:00:00Z"})
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse((self.store / "mcp-a.json.age").exists())
        self.assertFalse((self.store / "mcp-a.expiry").exists())
        # Both EXPIRES and IN on set refuses and stores nothing.
        res = self.run_cmd("set", "mcp-a", stdin_text='{"token":"tok"}\n',
                           env_over={"EXPIRES": "2099-01-01T00:00:00Z", "IN": "1h"})
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse((self.store / "mcp-a.json.age").exists())
        self.assertFalse((self.store / "mcp-a.expiry").exists())
        # Good EXPIRES stores both.
        res = self.run_cmd("set", "mcp-a", stdin_text='{"token":"tok"}\n',
                           env_over={"EXPIRES": "2099-01-01T00:00:00Z"})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.store / "mcp-a.json.age").exists())
        self.assertEqual(json.loads((self.store / "mcp-a.expiry").read_text()),
                         {"expires_at": "2099-01-01T00:00:00Z"})
        # Renewing without EXPIRES/IN leaves the recorded expiry untouched.
        res = self.run_cmd("set", "mcp-a", stdin_text='{"token":"tok2"}\n')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads((self.store / "mcp-a.expiry").read_text()),
                         {"expires_at": "2099-01-01T00:00:00Z"})
        # When unlocked, set with EXPIRES/IN updates both store and tmpfs copies.
        self.assertEqual(self.run_cmd("unlock").returncode, 0)
        unlocked_rec = self.runtime / "dockade" / "secrets" / "mcp-a.expiry"
        res = self.run_cmd("set", "mcp-a", stdin_text='{"token":"tok3"}\n',
                           env_over={"EXPIRES": "2099-04-01T00:00:00Z"})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads((self.store / "mcp-a.expiry").read_text()),
                         {"expires_at": "2099-04-01T00:00:00Z"})
        self.assertEqual(json.loads(unlocked_rec.read_text()),
                         {"expires_at": "2099-04-01T00:00:00Z"})
        self.assertEqual(stat.S_IMODE(unlocked_rec.stat().st_mode), 0o600)

    def test_subsecond_future_epoch_truncated_to_now_is_refused(self):
        import math
        import time
        plain = self.config / "secrets"
        plain.mkdir(parents=True, mode=0o700)
        # Start early in a whole second so `floor(now) + 0.95` is still strictly in
        # the future when bash spawns python3, yet truncates to the current second.
        now = time.time()
        frac = now - math.floor(now)
        if frac > 0.25:
            time.sleep(1.01 - frac)
            now = time.time()
        subsec = math.floor(now) + 0.95
        res = self.run_cmd("expiry", "mcp-subsec", env_over={"EXPIRES": f"{subsec:.2f}"})
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("in the past", res.stderr)
        self.assertFalse((plain / "mcp-subsec.expiry").exists())


if __name__ == "__main__":
    unittest.main()
