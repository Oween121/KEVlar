
import winreg


UNINSTALL_KEYS = [
    (
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        winreg.KEY_WOW64_64KEY,
    ),
    (
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        winreg.KEY_WOW64_32KEY,
    ),
    (
        winreg.HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        0,
    ),
]


def get_installed_software():
    """Return a list of installed applications and their versions."""

    installed_software = []

    for hive, registry_path, registry_flag in UNINSTALL_KEYS:
        try:
            with winreg.OpenKey(
                hive,
                registry_path,
                0,
                winreg.KEY_READ | registry_flag,
            ) as uninstall_key:

                number_of_subkeys = winreg.QueryInfoKey(uninstall_key)[0]

                for index in range(number_of_subkeys):
                    try:
                        subkey_name = winreg.EnumKey(uninstall_key, index)

                        with winreg.OpenKey(
                            uninstall_key, subkey_name
                        ) as application_key:

                            try:
                                name, _ = winreg.QueryValueEx(
                                    application_key, "DisplayName"
                                )
                            except OSError:
                                continue

                            try:
                                version, _ = winreg.QueryValueEx(
                                    application_key, "DisplayVersion"
                                )
                            except OSError:
                                version = "Unknown"

                            if name:
                                installed_software.append({
                                    "name": name,
                                    "version": version,
                                })

                    except OSError:
                        continue

        except OSError:
            continue

    return installed_software
