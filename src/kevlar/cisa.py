import json
import urllib.error
import urllib.request


CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


def get_kev_vulnerabilities():
    """Fetch known exploited vulnerabilities from CISA."""

    if not CISA_KEV_URL.startswith("https://"):
        raise ValueError("Only HTTPS URLs are allowed.")

    request = urllib.request.Request(
        CISA_KEV_URL,
        headers={"User-Agent": "KEVlar/1.0"},
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:  # nosec B310
            data = json.loads(response.read().decode("utf-8"))

    except urllib.error.HTTPError as error:
        raise RuntimeError(
            f"CISA returned HTTP error {error.code}."
        ) from error

    except urllib.error.URLError as error:
        raise RuntimeError(
            "Could not connect to CISA."
        ) from error

    except json.JSONDecodeError as error:
        raise RuntimeError(
            "CISA returned invalid JSON."
        ) from error

    return data.get("vulnerabilities", [])