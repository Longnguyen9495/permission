import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from permission_lab.cli import main, prepare_demo
from permission_lab.evidence import verify


class QuickStartTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = Path(self.tmp.name) / 'fixture'
        self.vault = Path(self.tmp.name) / 'vault'

    def test_prepare_demo_populates_five_samples(self):
        self.assertEqual(prepare_demo(self.fixture, self.vault), 5)
        self.assertEqual(verify(self.vault)['verified'], 5)
        self.assertTrue(verify(self.vault)['custody']['valid'])

    def test_prepare_demo_is_idempotent(self):
        prepare_demo(self.fixture, self.vault)
        prepare_demo(self.fixture, self.vault)
        self.assertEqual(verify(self.vault)['total'], 5)
        self.assertEqual(verify(self.vault)['custody']['events'], 5)

    def test_demo_cli_starts_localhost_and_browser(self):
        argv = ['permission-lab', 'demo', '--port', '8766',
                '--fixture', str(self.fixture), '--vault', str(self.vault)]
        with patch('sys.argv', argv), patch('permission_lab.cli.serve') as serve:
            main()
        serve.assert_called_once_with(self.vault, port=8766, open_browser=True)

    def test_demo_cli_no_browser(self):
        argv = ['permission-lab', 'demo', '--no-browser',
                '--fixture', str(self.fixture), '--vault', str(self.vault)]
        with patch('sys.argv', argv), patch('permission_lab.cli.serve') as serve:
            main()
        serve.assert_called_once_with(self.vault, port=8765, open_browser=False)


if __name__ == '__main__':
    unittest.main()
