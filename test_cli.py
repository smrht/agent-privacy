import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
SCRIPT=Path(__file__).with_name("agent_privacy.py")
class CliTests(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            for target in ("claude","codex","sift"):
                path=Path(d)/target
                for action in ("audit","plan"):
                    r=subprocess.run([sys.executable,str(SCRIPT),action,target,"--file",str(path)],capture_output=True,text=True)
                    self.assertEqual(r.returncode,0,r.stderr)
                    self.assertFalse(path.exists())
                r=subprocess.run([sys.executable,str(SCRIPT),"apply",target,"--file",str(path),"--yes"],capture_output=True)
                self.assertEqual(r.returncode,0)
                r=subprocess.run([sys.executable,str(SCRIPT),"audit",target,"--file",str(path)],capture_output=True,text=True)
                self.assertTrue(json.loads(r.stdout)["all_configured"])
                r=subprocess.run([sys.executable,str(SCRIPT),"undo","--file",str(path),"--yes"],capture_output=True)
                self.assertEqual(r.returncode,0)
                self.assertFalse(path.exists())
    def test_explicit_consent(self):
        r=subprocess.run([sys.executable,str(SCRIPT),"apply","claude"],capture_output=True)
        self.assertEqual(r.returncode,2)
    def test_invalid_input_no_disclosure(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"bad"; path.write_text('{"token":PRIVATE_VALUE')
            r=subprocess.run([sys.executable,str(SCRIPT),"plan","claude","--file",str(path)],capture_output=True,text=True)
            self.assertEqual(r.returncode,2)
            self.assertNotIn("PRIVATE_VALUE",r.stdout+r.stderr)
    def test_custom_home(self):
        with tempfile.TemporaryDirectory() as d:
            env=dict(os.environ,CODEX_HOME=d)
            r=subprocess.run([sys.executable,str(SCRIPT),"apply","codex","--yes"],env=env,capture_output=True)
            self.assertEqual(r.returncode,0)
            self.assertTrue((Path(d)/"config.toml").exists())
