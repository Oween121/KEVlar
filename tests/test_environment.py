import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

from kevlar.environment import (
    check_operating_system,
    check_python_version,
    check_reports_directory,
)


class TestEnvironment(unittest.TestCase):

    @patch("kevlar.environment.platform.system")
    def test_windows_is_supported(self, mock_system):
        mock_system.return_value = "Windows"
        self.assertTrue(check_operating_system())

    @patch("kevlar.environment.platform.system")
    def test_non_windows_is_rejected(self, mock_system):
        mock_system.return_value = "Linux"

        with self.assertRaises(RuntimeError):
            check_operating_system()

    def test_python_version_is_supported(self):
        self.assertTrue(check_python_version())

    def test_reports_directory_is_writable(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch("kevlar.environment.Path", wraps=Path) as mock_path:
                mock_path.return_value = Path(temp_dir)

                self.assertTrue(check_reports_directory())

    def test_missing_reports_directory_is_rejected(self):
        with patch("kevlar.environment.Path.exists", return_value=False):
            with self.assertRaises(RuntimeError):
                check_reports_directory()


if __name__ == "__main__":
    unittest.main()
