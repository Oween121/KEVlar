
import platform
import sys
from pathlib import Path


def check_operating_system():
    """Check that KEVlar is running on Windows."""

    if platform.system() != "Windows":
        raise RuntimeError("KEVlar can only run on Windows.")

    return True


def check_python_version():
    """Check that Python 3.10 or newer is installed."""

    if sys.version_info < (3, 10):
        raise RuntimeError(
            "KEVlar requires Python 3.10 or newer."
        )

    return True


def check_reports_directory():
    """Check that the reports directory exists and is writable."""

    reports_dir = Path("reports")

    if not reports_dir.exists():
        answer = input("The reports directory is missing. Create it? (Y/N): ")

        if answer.strip().upper() != "Y":
            raise RuntimeError("The reports directory is missing.")

        reports_dir.mkdir()

    if not reports_dir.is_dir():
        raise RuntimeError("The reports path is not a directory.")

    test_file = reports_dir / ".write_test"

    try:
        test_file.write_text("test", encoding="utf-8")
        test_file.unlink()
    except OSError as error:
        raise RuntimeError(
            "The reports directory is not writable."
        ) from error

    return True