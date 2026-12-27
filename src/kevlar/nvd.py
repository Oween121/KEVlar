import json
import urllib.error
import urllib.parse
import urllib.request


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def get_cves(keyword, results_per_page=10):
    """Fetch CVE records from the NVD API."""

    if not isinstance(keyword, str) or not keyword.strip():
        raise ValueError("A search keyword is required.")

    if not isinstance(results_per_page, int) or not 1 <= results_per_page <= 100:
        raise ValueError("results_per_page must be between 1 and 100.")

    params = urllib.parse.urlencode({
        "keywordSearch": keyword,
        "resultsPerPage": results_per_page,
    })

    url = f"{NVD_API_URL}?{params}"

    if not url.startswith("https://"):
        raise ValueError("Only HTTPS URLs are allowed.")

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "KEVlar/1.0"},
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:  # nosec B310
            data = json.loads(response.read().decode("utf-8"))

    except urllib.error.HTTPError as error:
        raise RuntimeError(
            f"NVD API returned HTTP error {error.code}."
        ) from error

    except urllib.error.URLError as error:
        raise RuntimeError(
            "Could not connect to the NVD API."
        ) from error

    except json.JSONDecodeError as error:
        raise RuntimeError(
            "NVD API returned invalid JSON."
        ) from error

    return data.get("vulnerabilities", [])