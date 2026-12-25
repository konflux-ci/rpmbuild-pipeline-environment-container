"""
Tests check_noarch.py.
"""

# disable W0201[attribute-defined-outside-init] in pylint
# pylint: disable=W0201

import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import check_noarch as check_noarch_module
from check_noarch import _main as check_noarch


class TestCheckNoarch(unittest.TestCase):
    """
    Unit tests for python_scripts/check_noarch.py.
    """
    maxDiff = None

    @pytest.fixture(autouse=True)
    def pytest_setup(self, capsys):
        """Setup capture of output/err."""
        self.capsys = capsys

    def test_all_noarch_rpm_matches(self):
        """
        Test that all noarch rpm matches.
        """
        result_dir = os.path.realpath(__file__)
        dirname = os.path.dirname(result_dir).removesuffix('tests')
        path_test_source = os.path.join(os.path.dirname(dirname), 'test-source-rpms', 'valid-noarch-subpackage')
        sys.argv = ["this", "--results-dir", path_test_source]
        check_noarch()
        actual = self.capsys.readouterr()
        expected = "All noarch rpms matches each other.\n"
        self.assertIn(expected, actual.out)

    def test_broken_noarch(self):
        """
        Test that noarch rpm is broken.
        """
        result_dir = os.path.realpath(__file__)
        dirname = os.path.dirname(result_dir).removesuffix('tests')
        path_test_source = os.path.join(os.path.dirname(dirname), 'test-source-rpms', 'broken-noarch-subpackage')
        sys.argv = ["this", "--results-dir", path_test_source]
        with pytest.raises(SystemExit) as re:
            check_noarch()
        assert re.value.code == 1
        actual = self.capsys.readouterr()
        expected = "test-noarch-check-noarch-1-1.fc42.noarch.rpm\tmismatch"
        self.assertIn(expected, actual.out)
        expected = "1 errors found"
        self.assertIn(expected, actual.out)

    def test_buildroot_repo_rpms_are_ignored(self):
        """Ignore buildroot dependencies but still compare built RPMs."""
        with tempfile.TemporaryDirectory() as result_dir:
            built_paths = [
                os.path.join(result_dir, arch, 'results', 'package-1-1.noarch.rpm')
                for arch in ('aarch64', 'x86_64')
            ]
            buildroot_path = os.path.join(
                result_dir, 'x86_64', 'results', 'buildroot_repo',
                'package-1-1.noarch.rpm'
            )
            for path in built_paths + [buildroot_path]:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, 'wb'):
                    pass

            original_argv = sys.argv
            sys.argv = ["this", "--results-dir", result_dir]
            try:
                with patch.object(
                    check_noarch_module.subprocess,
                    'run',
                    return_value=SimpleNamespace(returncode=0, stdout=b''),
                ) as rpmdiff:
                    check_noarch()
            finally:
                sys.argv = original_argv

            self.assertEqual(rpmdiff.call_count, 1)
            compared_paths = rpmdiff.call_args.args[0][-2:]
            self.assertEqual(set(compared_paths), set(built_paths))
            self.assertNotIn(buildroot_path, compared_paths)

    def test_buildroot_results_root_is_ignored(self):
        """Ignore RPMs when the supplied results root is inside buildroot_repo."""
        with tempfile.TemporaryDirectory() as temp_dir:
            result_dir = os.path.join(temp_dir, 'x86_64', 'results', 'buildroot_repo')
            # Keep both RPMs under the same basename in separate nested paths so
            # a missing root guard would invoke rpmdiff.
            rpm_paths = [
                os.path.join(result_dir, arch, 'package-1-1.noarch.rpm')
                for arch in ('aarch64', 'x86_64')
            ]
            for path in rpm_paths:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, 'wb'):
                    pass

            original_argv = sys.argv
            sys.argv = ["this", "--results-dir", result_dir]
            try:
                with patch.object(
                    check_noarch_module.subprocess,
                    'run',
                    return_value=SimpleNamespace(returncode=0, stdout=b''),
                ) as rpmdiff:
                    check_noarch()
            finally:
                sys.argv = original_argv

            rpmdiff.assert_not_called()
