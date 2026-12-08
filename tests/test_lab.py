import json
import tempfile
import unittest
from pathlib import Path
from permission_lab.core import collect, generate, verify

class LabTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.data = self.root/'fixture'
        self.vault = self.root/'vault'
        generate(self.data)

    def test_public_only(self):
        items = collect(self.data, self.vault, {'public'})
        self.assertEqual(len(items), 2)
        self.assertEqual(verify(self.vault)['verified'], 2)

    def test_investigator_access_no_backup(self):
        items = collect(self.data, self.vault, {'investigator'})
        self.assertEqual(len(items), 4)
        self.assertNotIn('deleted', [i['classification'] for i in items])

    def test_authorized_backup(self):
        items = collect(self.data, self.vault, {'investigator'}, True)
        self.assertEqual(len(items), 5)
        self.assertEqual(verify(self.vault)['verified'], 5)

    def test_tampering_detected(self):
        items = collect(self.data, self.vault, {'public'})
        (self.vault/'objects'/items[0]['sha256']).write_bytes(b'changed')
        self.assertEqual(len(verify(self.vault)['failed']), 1)

    def test_source_integrity_detected(self):
        (self.data/'records/public/loan_terms.txt').write_text('tampered', encoding='utf-8')
        with self.assertRaises(ValueError):
            collect(self.data, self.vault, {'public'})

    def test_no_path_traversal(self):
        manifest = json.loads((self.data/'manifest.json').read_text())
        manifest[0]['relative_path'] = '../secret.txt'
        (self.data/'manifest.json').write_text(json.dumps(manifest))
        with self.assertRaises(ValueError):
            collect(self.data, self.vault, {'public'})

if __name__ == '__main__':
    unittest.main()
