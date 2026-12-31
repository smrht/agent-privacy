import json, os, tempfile, tomllib, unittest
from pathlib import Path
from unittest.mock import patch
import agent_privacy as p
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file=Path(self.tmp.name)/"config"
    def cycle(self,target,raw):
        self.file.write_bytes(raw)
        self.file.chmod(0o640)
        p.apply(self.file,target)
        self.assertTrue(p.audit(self.file,target)["all_configured"])
        self.assertEqual(self.file.stat().st_mode & 0o777,0o640)
        backup=Path(str(self.file)+".agent-privacy-backup.json")
        self.assertEqual(backup.stat().st_mode & 0o777,0o600)
        p.undo(self.file)
        self.assertEqual(self.file.read_bytes(),raw)
        self.assertFalse(backup.exists())
    def test_claude(self): self.cycle("claude",b'{"env":{"CUSTOM":"keep"},"model":"keep"}')
    def test_codex(self): self.cycle("codex",b'# keep\nmodel="keep"\n[analytics]\nenabled=true # old\n[other]\nkey=4\n')
    def test_empty_tables(self): self.cycle("codex",b'[analytics]\n[feedback]\n')
    def test_hosts(self): self.cycle("sift",b'127.0.0.1 localhost\n# retain\n')
    def test_hosts_no_newline(self): self.cycle("sift",b'127.0.0.1 localhost')
    def test_idempotent(self):
        for target in ("claude","codex","sift"):
            first=p.transform(b"",target)
            self.assertEqual(first,p.transform(first,target))
    def test_unsupported(self):
        for raw in (b'analytics.enabled=true',b'analytics={enabled=true}'):
            with self.assertRaises(ValueError): p.transform(raw,"codex")
    def test_bad_json(self):
        for raw in (b'{"secret":broken',b'[]',b'{"env":[]}'):
            with self.assertRaises(ValueError): p.transform(raw,"claude")
    def test_partial_block(self):
        with self.assertRaises(ValueError): p.transform(p.BEGIN.encode(),"sift")
    def test_conflicting_host(self):
        self.file.write_text(p.BLOCK+f'8.8.8.8 {p.HOST}\n')
        self.assertFalse(p.audit(self.file,"sift")["all_configured"])
    def test_new_file(self):
        p.apply(self.file,"claude"); p.undo(self.file)
        self.assertFalse(self.file.exists())
    def test_later_edit(self):
        p.apply(self.file,"claude")
        self.file.write_text('{"new":"edit"}')
        with self.assertRaises(ValueError): p.undo(self.file)
        self.assertEqual(self.file.read_text(),'{"new":"edit"}')
    def test_existing_backup(self):
        p.apply(self.file,"claude"); self.file.write_text('{}')
        with self.assertRaises(ValueError): p.apply(self.file,"claude")
    def test_symlink(self):
        other=self.file.with_name("other"); other.write_text('{}')
        self.file.symlink_to(other)
        with self.assertRaises(ValueError): p.apply(self.file,"claude")
    def test_hardlink(self):
        self.file.write_text('{}'); os.link(self.file,self.file.with_name("other"))
        with self.assertRaises(ValueError): p.apply(self.file,"claude")
    def test_no_disclosure(self):
        self.file.write_text('{"secret":"never-output"}')
        self.assertNotIn("never-output",json.dumps(p.audit(self.file,"claude")))
        self.assertEqual(self.file.read_text(),'{"secret":"never-output"}')
    def test_dns_controls(self):
        for address,expected in (("127.0.0.1",True),("8.8.8.8",False)):
            with patch("socket.getaddrinfo",return_value=[(0,0,0,"",(address,443))]):
                r=p.verify_dns()
            self.assertEqual(r["all_resolved_addresses_local"],expected)
            self.assertFalse(r["network_egress_verified"])
    def test_semantics(self):
        result=tomllib.loads(p.transform(b'[analytics]\nother=true\n[feedback]\nenabled=true\n',"codex").decode())
        self.assertTrue(result["analytics"]["other"])
        self.assertFalse(result["feedback"]["enabled"])
if __name__=="__main__": unittest.main()
