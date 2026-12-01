import importlib.util
import pathlib
import tempfile
import unittest


SCRIPT = pathlib.Path(__file__).resolve().parents[1] / 'original_runtime_inventory.py'


class OriginalInventoryTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), 'original runtime inventory must exist')
        spec = importlib.util.spec_from_file_location('original_inventory', SCRIPT)
        self.inventory = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.inventory)

    def test_missing_tools_and_assets_never_accepted(self):
        result = self.inventory.evaluate({}, {}, image='sha256:' + 'a' * 64)
        self.assertFalse(result['accepted'])
        self.assertFalse(result['modules']['nuclei']['available'])
        self.assertFalse(result['modules']['enumeration']['available'])
        self.assertIn('nmap', result['modules']['recon']['missing_tools'])

    def test_presence_without_validated_assets_is_insufficient(self):
        tools = {name: {'available': True, 'version': 'fixture'}
                 for name in self.inventory.TOOL_COMMANDS}
        assets = {'python/' + module: {'valid': True} for module in self.inventory.MODULE_TOOLS}
        result = self.inventory.evaluate(tools, assets, image='sha256:' + 'a' * 64)
        self.assertFalse(result['accepted'])
        self.assertFalse(result['modules']['webscan']['available'])
        self.assertTrue(result['modules']['ssl_tls']['available'])

    def test_tree_hash_detects_content_and_name_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / 'one.yaml').write_text('template')
            before = self.inventory.tree_hash(root)
            (root / 'one.yaml').rename(root / 'two.yaml')
            self.assertNotEqual(before, self.inventory.tree_hash(root))
            (root / 'two.yaml').write_text('changed')
            self.assertNotEqual(before, self.inventory.tree_hash(root))

    def test_complete_inventory_still_requires_explicit_fixture_evidence(self):
        tools = {name: {'available': True, 'version': 'fixture'}
                 for name in self.inventory.TOOL_COMMANDS}
        assets = {name: {'valid': True, 'sha256': 'a' * 64}
                  for name in self.inventory.REQUIRED_ASSETS}
        assets['zap'] = {'valid': True, 'image': 'sha256:' + 'b' * 64}
        result = self.inventory.evaluate(tools, assets, image='sha256:' + 'a' * 64)
        self.assertFalse(result['accepted'])
        self.assertTrue(all(module['available'] for module in result['modules'].values()))
        self.assertIn('controlled-fixture verification not supplied', result['acceptance_errors'])

    def test_missing_zap_python_sdk_is_unavailable_despite_tool_binaries(self):
        tools = {name: {'available': True, 'version': 'fixture'}
                 for name in self.inventory.TOOL_COMMANDS}
        assets = {name: {'valid': True} for name in self.inventory.REQUIRED_ASSETS}
        assets['python/webscan'] = {'valid': False, 'error': 'No module named zapv2'}
        result = self.inventory.evaluate(tools, assets, image='sha256:' + 'a' * 64)
        self.assertFalse(result['modules']['webscan']['available'])


if __name__ == '__main__':
    unittest.main()
