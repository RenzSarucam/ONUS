import importlib.util
from pathlib import Path
import tempfile
import unittest
import zipfile


SCRIPT = Path(__file__).resolve().parents[1] / 'prepare_original_assets.py'


class OriginalAssetTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), 'asset preparation helper must exist')
        spec = importlib.util.spec_from_file_location('prepare_assets', SCRIPT)
        self.helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.helper)

    def test_archive_hash_is_checked_before_extracting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'templates.zip'
            with zipfile.ZipFile(archive, 'w') as bundle:
                bundle.writestr('source/http/cves/example.yaml', 'id: example')
            with self.assertRaisesRegex(ValueError, 'archive SHA256 mismatch'):
                self.helper.prepare_templates(archive, root / 'out', '0' * 64)
            self.assertFalse((root / 'out').exists())

    def test_incomplete_categories_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'templates.zip'
            with zipfile.ZipFile(archive, 'w') as bundle:
                bundle.writestr('source/http/cves/example.yaml', 'id: example')
            with self.assertRaisesRegex(ValueError, 'missing template categories'):
                self.helper.prepare_templates(archive, root / 'out', self.helper.file_hash(archive))

    def test_archive_path_traversal_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'templates.zip'
            with zipfile.ZipFile(archive, 'w') as bundle:
                for category in ('cves', 'vulnerabilities', 'misconfiguration', 'exposed-panels', 'technologies', 'exposures'):
                    bundle.writestr(f'source/http/{category}/fixture.yaml', 'id: fixture')
                bundle.writestr('source/code/exploit.yaml', 'code: dangerous')
                bundle.writestr('source/http/cves/../../../escape.yaml', 'unsafe')
            with self.assertRaisesRegex(ValueError, 'unsafe archive path'):
                self.helper.prepare_templates(archive, root / 'out', self.helper.file_hash(archive))

    def test_extracts_all_six_categories_but_excludes_code_templates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / 'templates.zip'
            categories = ('cves', 'vulnerabilities', 'misconfiguration', 'exposed-panels', 'technologies', 'exposures')
            with zipfile.ZipFile(archive, 'w') as bundle:
                for category in categories:
                    bundle.writestr(f'source/http/{category}/fixture.yaml', 'id: fixture')
                bundle.writestr('source/code/exploit.yaml', 'code: forbidden')
                bundle.writestr('source/helpers/wordpress/plugins/example.txt', '1.2.3')
            result = self.helper.prepare_templates(archive, root / 'out', self.helper.file_hash(archive))
            self.assertEqual(len(list((root / 'out').rglob('*.yaml'))), 6)
            self.assertFalse((root / 'out' / 'code').exists())
            self.assertEqual(result['nuclei_templates']['protocol'], 'http')
            self.assertTrue((root / 'out' / 'assets.lock.json').is_file())
            self.assertEqual((root / 'out' / 'nuclei' / 'helpers' / 'wordpress' / 'plugins' / 'example.txt').read_text(), '1.2.3')


if __name__ == '__main__':
    unittest.main()
