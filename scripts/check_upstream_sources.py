"""Recheck audited GitHub source hashes without installing or executing upstream code."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sys
from urllib.request import Request, urlopen


MANIFEST = Path(__file__).parent / "tests/fixtures/upstream/sources.json"


def check_source(item):
    repository, commit, path, expected = item
    url = f"https://raw.githubusercontent.com/{repository}/{commit}/{path}"
    try:
        request = Request(url, headers={"User-Agent": "CyberAutonomyArena-config-audit"})
        with urlopen(request, timeout=45) as response:
            actual = hashlib.sha256(response.read()).hexdigest()
        return None if actual == expected else f"Source hash changed: {url}"
    except Exception as error:
        return f"Cannot verify {url}: {type(error).__name__}"


def main():
    sources = json.loads(MANIFEST.read_text())["sources"].values()
    checks = [(source["repository"], source["commit"], path, digest)
              for source in sources for path, digest in source["files"].items()]
    with ThreadPoolExecutor(max_workers=6) as pool:
        failures = [failure for failure in pool.map(check_source, checks) if failure]
    for failure in failures:
        print(failure, file=sys.stderr)
    print(f"Verified {len(checks) - len(failures)}/{len(checks)} pinned upstream source files.")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
