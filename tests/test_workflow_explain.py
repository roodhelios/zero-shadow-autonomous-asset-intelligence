"""Catalog inspection never imports an exercise or claims installed readiness."""
from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
import json
import subprocess
import sys
import unittest
from unittest.mock import patch
from engine.__main__ import main,WORKFLOWS


class ExplainTests(unittest.TestCase):
    def test_every_catalog_entry_explains_exact_dispatch_without_import(self):
        with patch('engine.__main__.importlib.import_module',side_effect=AssertionError('must not import')):
            for name,module,dependencies,description in WORKFLOWS:
                with self.subTest(name=name),redirect_stdout(StringIO()) as output:
                    self.assertEqual(main(['explain',name,'--format','json']),0)
                    value=json.loads(output.getvalue())
                    self.assertEqual(value['command'],['python','-m','engine.'+module])
                    self.assertEqual(value['dependencies'],dependencies)
                    self.assertEqual(value['description'],description)
                    self.assertFalse(value['executed']);self.assertFalse(value['dependencies_checked'])

    def test_plain_help_and_bad_name_never_import(self):
        with patch('engine.__main__.importlib.import_module',side_effect=AssertionError('must not import')):
            with redirect_stdout(StringIO()) as output:self.assertEqual(main(['explain','inventory']),0)
            self.assertIn('not checked or installed',output.getvalue())
            with redirect_stdout(StringIO()),redirect_stderr(StringIO()),self.assertRaises(SystemExit):
                main(['explain','not-a-workflow'])

    def test_real_stdlib_only_entry_point_can_inspect_optional_exercise(self):
        result=subprocess.run([sys.executable,'-S','-m','engine','explain','ec2-approval','--format','json'],
            capture_output=True,text=True,check=True)
        value=json.loads(result.stdout)
        self.assertEqual(value['dependencies'],'requirements-review.txt')
        self.assertFalse(value['executed']);self.assertFalse(value['dependencies_checked'])


if __name__=='__main__':unittest.main()
