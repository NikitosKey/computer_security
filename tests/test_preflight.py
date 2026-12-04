import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "preflight.sh"
REQUIRED = ("git", "python3", "ssh", "curl")


class PreflightTests(unittest.TestCase):
    def run_preflight(self, tools):
        uname = shutil.which("uname")
        if uname is None:
            self.skipTest("preflight requires uname")
        with tempfile.TemporaryDirectory() as bin_dir:
            path = Path(bin_dir)
            (path / "uname").symlink_to(uname)
            for tool in tools:
                # The script checks whether these names resolve without running them.
                (path / tool).symlink_to("/bin/sh")
            return subprocess.run(
                ["/bin/sh", str(SCRIPT)],
                env={**os.environ, "PATH": bin_dir},
                capture_output=True,
                text=True,
            )

    def test_missing_optional_tool_does_not_fail_preflight(self):
        result = self.run_preflight(REQUIRED)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Optional: opencode", result.stdout)
        self.assertNotIn("Missing:", result.stdout)

    def test_missing_required_tool_fails_preflight(self):
        result = self.run_preflight(tool for tool in REQUIRED if tool != "python3")

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Missing: python3", result.stdout)
