
import unittest
from unittest.mock import patch, MagicMock

from kevlar.inventory import get_installed_software


class TestInventory(unittest.TestCase):

    @patch("kevlar.inventory.winreg")
    def test_returns_installed_software(self, mock_winreg):
        mock_winreg.HKEY_LOCAL_MACHINE = 1
        mock_winreg.HKEY_CURRENT_USER = 2
        mock_winreg.KEY_READ = 1
        mock_winreg.KEY_WOW64_64KEY = 2
        mock_winreg.KEY_WOW64_32KEY = 4

        registry_key = MagicMock()
        registry_key.__enter__.return_value = registry_key

        mock_winreg.OpenKey.return_value = registry_key

        # One application in the first registry location.
        # The other two locations contain no applications.
        mock_winreg.QueryInfoKey.side_effect = [
            (1, 0, 0),
            (0, 0, 0),
            (0, 0, 0),
        ]

        mock_winreg.EnumKey.return_value = "TestApplication"

        mock_winreg.QueryValueEx.side_effect = [
            ("Test Application", 1),
            ("1.0.0", 1),
        ]

        result = get_installed_software()

        self.assertIsInstance(result, list)
        self.assertEqual(len(result), 1)
        self.assertEqual(
            result[0],
            {
                "name": "Test Application",
                "version": "1.0.0",
            },
        )

    @patch("kevlar.inventory.winreg")
    def test_handles_missing_registry_keys(self, mock_winreg):
        mock_winreg.HKEY_LOCAL_MACHINE = 1
        mock_winreg.HKEY_CURRENT_USER = 2
        mock_winreg.KEY_READ = 1
        mock_winreg.KEY_WOW64_64KEY = 2
        mock_winreg.KEY_WOW64_32KEY = 4

        mock_winreg.OpenKey.side_effect = OSError(
            "Registry key not found"
        )

        result = get_installed_software()

        self.assertEqual(result, [])


if __name__ == "__main__":
    unittest.main()
