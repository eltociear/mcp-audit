"""The bundled skill must match the scanner. Offline: python3 -m unittest tests.test_skill"""
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "mcp-audit")


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as fh:
        return fh.read()


class SkillTest(unittest.TestCase):
    def test_documented_commands_are_preapproved(self):
        text = read(SKILL, "SKILL.md")
        allowed = re.search(r'Bash\((python3 .*) \*\)', text).group(1)
        commands = [x for x in text.splitlines() if x.startswith("python3 ")]
        self.assertTrue(commands)
        for c in commands:
            self.assertTrue(c.startswith(allowed + " "), c)

    def test_scanner_copy_is_current(self):
        self.assertEqual(read(ROOT, "mcp_audit.py"), read(SKILL, "scripts", "mcp_audit.py"),
                         "run: cp mcp_audit.py skills/mcp-audit/scripts/")

    def test_options_exist(self):
        source = read(ROOT, "mcp_audit.py")
        for line in read(SKILL, "SKILL.md").splitlines():
            if line.startswith("python3 "):
                for flag in re.findall(r"(?<!\S)--[a-z][a-z-]+", line.split("  #")[0]):
                    self.assertRegex(source, r"[\"']%s[\"'=]" % flag, line)

    def test_scanner_starts(self):
        p = subprocess.run([sys.executable, "-I", os.path.join(SKILL, "scripts", "mcp_audit.py"), "--version"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_report_survives_a_windows_pipe(self):
        """Python on Windows writes cp1252 to a pipe. The report must still arrive, icons and all."""
        import test_family
        target = list(test_family.MAL)
        p = subprocess.run([sys.executable, os.path.join(ROOT, "mcp_audit.py")] + target, capture_output=True,
                           env=dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONUTF8="0"))
        self.assertEqual(p.returncode, 2, p.stderr.decode("utf-8", "replace"))
        self.assertTrue(p.stdout.decode("utf-8").strip())


if __name__ == "__main__":
    unittest.main()
