"""Read the deployed aggregate and confirm an invalid event cannot be recorded."""
import datetime as dt
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from build import AGENT, STATS, fetch, aggregate

aggregate(fetch(STATS, 512), dt.datetime.now(dt.timezone.utc).date())
request = Request(STATS.removesuffix("stats") + "events", data=b"{}",
                  headers={"Content-Type": "application/json", "User-Agent": AGENT})
try:
    with urlopen(request, timeout=10):
        raise RuntimeError("malformed event accepted")
except HTTPError as exc:
    if exc.code != 400:
        raise
print("Aggregate schema and invalid-event rejection passed.")
