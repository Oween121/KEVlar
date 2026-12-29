import json
import time
import socket
import urllib.error
import urllib.parse
import urllib.request

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

MAX_RETRIES = 3
RETRY_DELAY = 2
REQUEST_TIMEOUT = 30


def get_cves(keyword, results_per_page=100):
    """Fetch all available CVE records from the NVD API."""

    if not isinstance(keyword, str) or not keyword.strip():
        raise ValueError("A search keyword is required.")

    if (
        not isinstance(results_per_page, int)
        or isinstance(results_per_page, bool)
        or not 1 <= results_per_page <= 100
    ):
        raise ValueError("results_per_page must be between 1 and 100.")

    vulnerabilities = []
    start_index = 0
    total_results = None

    while total_results is None or start_index < total_results:

        params = urllib.parse.urlencode({
            "keywordSearch": keyword,
            "resultsPerPage": results_per_page,
            "startIndex": start_index,
        })

        url = f"{NVD_API_URL}?{params}"

        if not url.startswith("https://"):
            raise ValueError("Only HTTPS URLs are allowed.")

        request = urllib.request.Request(
            url,
            headers={"User-Agent": "KEVlar/1.0"},
        )

        for attempt in range(MAX_RETRIES + 1):
            try:
                # Use the fixed HTTPS NVD API endpoint.
                with urllib.request.urlopen(  # nosec B310
                    request,
                    timeout=REQUEST_TIMEOUT,
                ) as response:
                    data = json.loads(
                        response.read().decode("utf-8")
                    )
                break

            except urllib.error.HTTPError as error:
                if error.code == 429 and attempt < MAX_RETRIES:
                    delay = RETRY_DELAY * (2 ** attempt)
                    print(
                        f"NVD rate limit reached. "
                        f"Retrying in {delay} seconds..."
                    )
                    time.sleep(delay)
                    continue

                if error.code == 429:
                    raise RuntimeError(
                        "NVD API rate limit exceeded after retries."
                    ) from error

                raise RuntimeError(
                    f"NVD API returned HTTP error {error.code}."
                ) from error

            except (
                urllib.error.URLError,
                TimeoutError,
                socket.timeout,
            ) as error:
                if attempt < MAX_RETRIES:
                    delay = RETRY_DELAY * (2 ** attempt)
                    print(
                        f"NVD connection timed out or failed. "
                        f"Retrying in {delay} seconds..."
                    )
                    time.sleep(delay)
                    continue

                raise RuntimeError(
                    "Could not connect to the NVD API after retries."
                ) from error

            except json.JSONDecodeError as error:
                raise RuntimeError(
                    "NVD API returned invalid JSON."
                ) from error

        else:
            raise RuntimeError(
                "Could not retrieve data from the NVD API."
            )

        page_results = data.get("vulnerabilities", [])

        if total_results is None:
            total_results = data.get("totalResults", 0)

        vulnerabilities.extend(page_results)

        if not page_results:
            break

        start_index += len(page_results)

    return vulnerabilities