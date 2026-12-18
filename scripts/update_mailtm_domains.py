#!/usr/bin/env python3
"""
update_mailtm_domains.py - add the domains mail.tm currently hands out to the
disposable-domain lookup.

The advisory names mail.tm. Addresses on that service are not always
@mail.tm: mail.tm serves mail on a short list of other domains and changes that
list over time. Its public API lists the current ones. Run this now and then and
commit the result, so the sign-up queries catch the other domains too.

The list goes to iocs/lookups/ounc103_disposable_domains.csv only. It is not
added to iocs/iocs.csv, because those domains were not named in the advisory
and the stack would sweep hosts for them.

Run:
    python3 scripts/update_mailtm_domains.py               # fetch from https://api.mail.tm/domains
    python3 scripts/update_mailtm_domains.py --from-file saved.json   # offline, from a saved API response
    python3 scripts/update_mailtm_domains.py --dry-run     # print what would change
"""
import argparse
import csv
import json
import re
import sys
import urllib.request
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LOOKUP = REPO / "iocs/lookups/ounc103_disposable_domains.csv"
API = "https://api.mail.tm/domains"
# A domain name: labels of letters, digits and hyphens. Anything else in the API
# response is ignored rather than written into a lookup that SIEMs will load.
DOMAIN_RX = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def domains_from_api(payload: object) -> list[str]:
    """mail.tm returns JSON-LD: {"hydra:member": [{"domain": "...", "isActive": true}, ...]}.
    Some clients ask for plain JSON and get a bare list instead; accept both."""
    members = payload.get("hydra:member", []) if isinstance(payload, dict) else payload
    out = []
    for m in members or []:
        if not isinstance(m, dict) or m.get("isActive") is False:
            continue
        d = str(m.get("domain", "")).strip().lower()
        if DOMAIN_RX.match(d):
            out.append(d)
    return sorted(set(out))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--from-file", type=Path, help="read a saved API response instead of fetching")
    ap.add_argument("--lookup", type=Path, default=LOOKUP)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)

    if a.from_file:
        payload = json.loads(a.from_file.read_text(encoding="utf-8"))
    else:
        req = urllib.request.Request(API, headers={"Accept": "application/ld+json",
                                                   "User-Agent": "o-unc-103-detection domain updater"})
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 - fixed https URL
            payload = json.load(r)
    found = domains_from_api(payload)
    if not found:
        print("no domains in the response; lookup left as it is", file=sys.stderr)
        return 1

    rows = []
    if a.lookup.exists():
        with a.lookup.open(encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
    have = {r["domain"].lower() for r in rows}
    today = date.today().isoformat()
    new = [d for d in found if d not in have]
    for d in new:
        rows.append({"domain": d, "is_disposable": "true", "source": "mail.tm domain list (api.mail.tm/domains)",
                     "retrieved": today})
    print(f"{len(found)} domains from mail.tm, {len(new)} new: {', '.join(new) or 'none'}")
    if a.dry_run or not new:
        return 0
    with a.lookup.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["domain", "is_disposable", "source", "retrieved"], lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
