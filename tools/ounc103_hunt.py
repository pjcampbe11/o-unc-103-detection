#!/usr/bin/env python3
"""
ounc103_hunt.py - offline O-UNC-103 hunt over exported Okta System Log and Auth0 logs.

Why this exists
---------------
Not everyone has Okta or Auth0 logs in a SIEM. Both products let an admin export
logs as JSON (Okta: GET /api/v1/logs, or the System Log "Download CSV/JSON";
Auth0: the Management API /api/v2/logs endpoint or a log stream to a file). This
script runs the same checks as the Sigma/SPL/KQL content in this repo over those
files, with nothing but the Python standard library, so it works on a locked-down
analyst laptop or inside an incident response VM.

What it reads
-------------
  * A JSON array of events, or JSON Lines (one event per line). Both are common.
  * Okta events are recognised by having "eventType". Auth0 events by having a
    short "type" code (ss, fs, seccft, ...). Auth0 log-stream records that wrap
    the event as {"log_id": ..., "data": {...}} are unwrapped.

What it prints
--------------
One finding per line, as JSON (default) or a readable table (--table). Each
finding names the check, the key it grouped on (IP, user, session...), and the
evidence. Exit code: 0 = nothing found, 1 = findings, 2 = bad input.

Every check maps to a file in rules/sigma and queries/. The regular expressions
live in PATTERNS below and tests/test_patterns.py makes sure they stay identical
to the ones in the Sigma rules, so the two never drift apart.

Run
---
    python3 tools/ounc103_hunt.py okta_logs.json auth0_logs.jsonl
    python3 tools/ounc103_hunt.py --table --admins admins.txt okta_logs.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

# ---------------------------------------------------------------------------
# Shared patterns. Keep these byte-for-byte equal to the Sigma rules
# (tests/test_patterns.py checks). The (?i) flag is inside the pattern so the
# same string works in Sigma, Splunk (PCRE) and Python.
# ---------------------------------------------------------------------------
PATTERNS = {
    # Probe-style sign-up addresses Okta saw: zzz..., i<digits>, ...pentest...
    "probe_email": r"(?i)^(zzz[^@]*|i[0-9]+|[^@]*pentest[^@]*)@",
    # Service or integration accounts by name. Edit for your naming standard.
    "service_account": r"(?i)^(svc|srv|sa|service|api|integration|automation|bot)[._-]",
    # Apps worth watching when someone is newly assigned to them.
    "sensitive_app": r"(?i)(vpn|globalprotect|anyconnect|pulse|ivanti|forti|zscaler|netskope|openvpn|wireguard|aws|azure|google cloud|github|gitlab|jenkins|snowflake|databricks)",
    # Subset of sensitive_app: VPN-type apps (the advisory calls out VPN interest).
    "vpn_app": r"(?i)vpn|globalprotect|anyconnect|pulse|ivanti|forti|zscaler|netskope|openvpn|wireguard",
    # Auth0 Management API paths that change passwords or MFA.
    "auth0_mfa_path": r"(?i)^/api/v2/(users/[^/]+/(multifactor|authentication-methods|authenticators|recovery-code-regeneration)|tickets/password-change|guardian/enrollments)",
}
RX = {name: re.compile(p) for name, p in PATTERNS.items()}

# Domains of disposable mail services. Only mail.tm is named in the advisory;
# scripts/update_mailtm_domains.py can add the other domains mail.tm serves.
DEFAULT_DISPOSABLE = {"mail.tm"}

# ASNs Okta named as sources of O-UNC-103 activity (both are hosting providers).
REPORTED_ASNS = {152194: "CTG Server Limited", 47583: "Hostinger Operations UAB"}

# Okta event types grouped by what they mean for this campaign.
OKTA_RESET_EVENTS = {"user.mfa.factor.reset_all", "user.mfa.factor.deactivate", "user.account.reset_password"}
OKTA_FOLLOW_ON = re.compile(
    r"^(user\.session\.start|user\.authentication\.sso|app\.oauth2\.|app\.generic\.unauth_app_access_attempt"
    r"|application\.user_membership\.add|user\.mfa\.factor\.|user\.account\.reset_password|system\.api_token\.create)"
)

# Thresholds. Same defaults as the SIEM queries; change them on the command line.
DEFAULTS = {
    "burst_apps": 10,        # distinct apps per user per minute (unauthorized attempts, rapid SSO)
    "probe_clients": 5,      # distinct OAuth clients per IP per 10 minutes (probing, M2M spraying)
    "chain_hours": 72,       # recon -> follow-on activity window
}


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------
def load_events(path: Path) -> list[dict]:
    """Read a JSON array or JSON Lines file and return a list of event dicts."""
    text = path.read_text(encoding="utf-8-sig").strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
    else:
        data = [json.loads(line) for line in text.splitlines() if line.strip()]
    out = []
    for ev in data:
        # Auth0 log streams wrap the real event in "data".
        if isinstance(ev, dict) and "data" in ev and isinstance(ev["data"], dict) and "type" in ev["data"]:
            ev = ev["data"]
        if isinstance(ev, dict):
            out.append(ev)
    return out


def parse_time(ev: dict) -> datetime | None:
    """Okta uses 'published', Auth0 uses 'date'. Both are ISO 8601 with a Z."""
    raw = ev.get("published") or ev.get("date")
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def get(d: dict, dotted: str, default=None):
    """Walk a dotted path through nested dicts: get(ev, 'client.userAgent.os')."""
    cur = d
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return default
        cur = cur.get(part)
        if cur is None:
            return default
    return cur


def targets(ev: dict, kind: str) -> list[dict]:
    """Okta puts users, apps and clients in a 'target' list; pick the ones of one type."""
    return [t for t in (ev.get("target") or []) if isinstance(t, dict) and t.get("type") == kind]


def first_target(ev: dict) -> dict:
    t = ev.get("target") or []
    return t[0] if t and isinstance(t[0], dict) else {}


def token_id(ev: dict) -> str | None:
    """API token used for the call. VERIFY in your tenant: transaction.detail.requestApiTokenId."""
    return get(ev, "transaction.detail.requestApiTokenId")


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------
class Findings:
    def __init__(self):
        self.items: list[dict] = []

    def add(self, check: str, key: str, when, **evidence):
        self.items.append({
            "check": check,
            "key": key,
            "time": when.isoformat() if isinstance(when, datetime) else when,
            **evidence,
        })


def sliding_distinct(rows: list[tuple[datetime, str]], window: timedelta) -> tuple[int, list[str], datetime | None]:
    """Largest number of distinct values seen inside any window of the given length.

    rows is a list of (time, value). Returns (best count, the values, window start).
    Simple two-pointer sweep; fine for the event volumes an export holds.
    """
    rows = sorted(r for r in rows if r[0] is not None and r[1])
    best, best_vals, best_start = 0, [], None
    j = 0
    for i in range(len(rows)):
        while rows[i][0] - rows[j][0] > window:
            j += 1
        vals = {v for _, v in rows[j:i + 1]}
        if len(vals) > best:
            best, best_vals, best_start = len(vals), sorted(vals), rows[j][0]
    return best, best_vals, best_start


# ---------------------------------------------------------------------------
# Okta checks
# ---------------------------------------------------------------------------
def okta_checks(events: list[dict], f: Findings, disposable: set[str], admins: set[str], th: dict):
    unauth = defaultdict(list)       # actor -> [(time, app)]
    sso = defaultdict(list)          # actor -> [(time, app)]
    sessions = defaultdict(list)     # externalSessionId -> [(time, os)]
    probes = defaultdict(list)       # ip -> [(time, client)]
    m2m = defaultdict(list)          # ip -> [(time, client)]
    svc_sessions = defaultdict(lambda: {"start": None, "mfa": False, "ip": None})
    recon = {}                       # asn-or-ip -> (time, account)
    test_accounts = set()            # logins created in the recon wave, excluded from follow-on
    redirect = defaultdict(lambda: {"first": None, "count": 0, "clients": set(), "asn": None})
    asn_hits = defaultdict(lambda: {"first": None, "count": 0, "events": set(), "actors": set(), "asn": None})
    follow = defaultdict(list)       # asn-or-ip -> [(time, eventType)]

    for ev in events:
        et = ev.get("eventType", "")
        ts = parse_time(ev)
        ip = get(ev, "client.ipAddress") or "unknown"
        asn = get(ev, "securityContext.asNumber")
        actor = get(ev, "actor.alternateId") or ""
        result = get(ev, "outcome.result")
        key = f"AS{asn}" if asn else ip

        # D1: disposable or probe-style sign-ups
        if et == "user.lifecycle.create":
            for u in targets(ev, "User") or [first_target(ev)]:
                login = (u.get("alternateId") or "").lower()
                domain = login.rpartition("@")[2]
                if domain in disposable or RX["probe_email"].search(login):
                    f.add("okta_disposable_or_probe_signup", login, ts, ip=ip, asn=asn,
                          disposable=domain in disposable, actor=actor)
                    recon.setdefault(key, (ts, login))
                    test_accounts.add(login)
            # D9: user created with an API token
            if token_id(ev):
                f.add("okta_user_created_by_api_token", token_id(ev), ts, ip=ip,
                      new_user=first_target(ev).get("alternateId"))

        # D2: mismatched redirect URI
        # Rolled up per source IP: one developer typo is one event, probing is many clients.
        if et == "app.oauth2.token.grant" and result == "FAILURE" and get(ev, "outcome.reason") == "mismatched_redirect_uri":
            r = redirect[ip]
            r["first"] = r["first"] or ts
            r["count"] += 1
            r["clients"].add(first_target(ev).get("alternateId"))
            r["asn"] = asn

        # D4: OAuth probing raw material
        if et == "app.oauth2.as.authorize.scope_denied" or (
                re.match(r"^app\.oauth2\.(as\.)?token\.grant", et) and result == "FAILURE"):
            probes[ip].append((ts, first_target(ev).get("alternateId") or first_target(ev).get("id")))

        # D8: client_credentials grants per IP (grant type field: VERIFY)
        if re.match(r"^app\.oauth2\.(as\.)?token\.grant", et) and get(ev, "debugContext.debugData.grantType") == "client_credentials":
            m2m[ip].append((ts, actor or first_target(ev).get("alternateId")))

        # D7: reported ASNs
        # Rolled up per source IP, because the analyst pivots on the IP.
        if asn in REPORTED_ASNS:
            h = asn_hits[ip]
            h["first"] = h["first"] or ts
            h["count"] += 1
            h["events"].add(et)
            h["actors"].add(actor)
            h["asn"] = asn

        # D11, D18: secret reads and API token creation
        if et == "app.oauth2.client.read_client_secret":
            f.add("okta_client_secret_read", actor, ts, ip=ip, client=first_target(ev).get("displayName"))
        if et == "system.api_token.create":
            f.add("okta_api_token_created", actor, ts, ip=ip, asn=asn)

        # D10: resets on admins, or by an API token
        if et in OKTA_RESET_EVENTS:
            for u in targets(ev, "User"):
                login = (u.get("alternateId") or "").lower()
                if login in admins or token_id(ev):
                    f.add("okta_privileged_reset", login, ts, event=et, actor=actor, ip=ip,
                          admin=login in admins, by_api_token=bool(token_id(ev)))

        # D13: sensitive app assignment
        if et == "application.user_membership.add":
            for app in targets(ev, "AppInstance"):
                name = app.get("displayName") or ""
                if RX["sensitive_app"].search(name):
                    users = [u.get("alternateId") for u in targets(ev, "User")]
                    f.add("okta_sensitive_app_assignment", name, ts, users=users, actor=actor, ip=ip,
                          by_api_token=bool(token_id(ev)))

        # D14 / D16 raw material
        if et == "app.generic.unauth_app_access_attempt":
            for app in targets(ev, "AppInstance"):
                unauth[actor].append((ts, app.get("displayName")))
        if et == "user.authentication.sso" and result == "SUCCESS" and \
                get(ev, "debugContext.debugData.initiationType") == "IDP_INITIATED":
            for app in targets(ev, "AppInstance"):
                sso[actor].append((ts, app.get("displayName")))

        # D15 raw material: OS per session
        sid = get(ev, "authenticationContext.externalSessionId")
        os_name = get(ev, "client.userAgent.os")
        if sid and sid != "unknown" and os_name:
            sessions[sid].append((ts, os_name))

        # D5 raw material: service-style accounts, session start vs MFA in the same session
        if RX["service_account"].search(actor) and result == "SUCCESS" and sid:
            s = svc_sessions[(actor, sid)]
            if et == "user.session.start":
                s["start"], s["ip"] = ts, ip
            if et == "user.authentication.auth_via_mfa":
                s["mfa"] = True

        # D17 raw material: a successful sign-in, grant or admin change by an account
        # that is not itself a test account. The failed probing in the recon wave
        # does not count, otherwise the chain would fire on the recon wave alone.
        if OKTA_FOLLOW_ON.match(et) and result == "SUCCESS" and actor.lower() not in test_accounts \
                and actor.lower().rpartition("@")[2] not in disposable and not RX["probe_email"].search(actor):
            follow[key].append((ts, et))

    # ---- roll-ups ----
    for ip, r in redirect.items():
        f.add("okta_oauth_mismatched_redirect_uri", ip, r["first"], failures=r["count"],
              clients=len(r["clients"]), asn=r["asn"])
    for ip, h in asn_hits.items():
        f.add("okta_reported_asn", ip, h["first"], asn=h["asn"], as_org=REPORTED_ASNS[h["asn"]], events=h["count"],
              event_types=sorted(h["events"]), actors=sorted(a for a in h["actors"] if a))

    # ---- windowed checks ----
    one_min, ten_min = timedelta(minutes=1), timedelta(minutes=10)
    for actor, rows in unauth.items():
        n, vals, start = sliding_distinct(rows, one_min)
        if n >= th["burst_apps"]:
            f.add("okta_unauth_app_access_burst", actor, start, apps=n, app_list=vals)
        vpn = sorted({a for _, a in rows if a and RX["vpn_app"].search(a)})
        if vpn:
            f.add("okta_vpn_app_interest", actor, min(t for t, _ in rows if t), vpn_apps=vpn)
    for actor, rows in sso.items():
        n, vals, start = sliding_distinct(rows, one_min)
        if n >= th["burst_apps"]:
            f.add("okta_rapid_sso_many_apps", actor, start, apps=n, app_list=vals)
    for sid, rows in sessions.items():
        n, vals, start = sliding_distinct(rows, timedelta(seconds=60))
        if n >= 2:
            f.add("okta_session_os_change", sid, start, operating_systems=vals)
    for ip, rows in probes.items():
        n, vals, start = sliding_distinct(rows, ten_min)
        if n >= th["probe_clients"]:
            f.add("okta_oauth_probe_burst", ip, start, clients=n)
    for ip, rows in m2m.items():
        n, vals, start = sliding_distinct(rows, ten_min)
        if n >= th["probe_clients"]:
            f.add("okta_client_credentials_many_clients", ip, start, clients=n, client_list=vals)
    for (actor, sid), s in svc_sessions.items():
        if s["start"] and not s["mfa"]:
            f.add("okta_service_account_session_no_mfa", actor, s["start"], session=sid, ip=s["ip"])
    window = timedelta(hours=th["chain_hours"])
    for key, (rtime, account) in recon.items():
        later = sorted(t for t, _ in follow.get(key, []) if t and rtime and rtime < t <= rtime + window)
        if later:
            f.add("okta_recon_to_access_chain", key, rtime, test_account=account,
                  first_follow_on=later[0].isoformat(), gap_hours=round((later[0] - rtime).total_seconds() / 3600, 1))


# ---------------------------------------------------------------------------
# Auth0 checks
# ---------------------------------------------------------------------------
def auth0_checks(events: list[dict], f: Findings, disposable: set[str], th: dict):
    cc = defaultdict(list)           # ip -> [(time, client_id)]
    reads, exchanges = [], []
    for ev in events:
        t = ev.get("type")
        ts = parse_time(ev)
        ip = ev.get("ip") or "unknown"
        user = (ev.get("user_name") or "").lower()
        if t in ("ss", "fs"):
            domain = user.rpartition("@")[2]
            if domain in disposable or RX["probe_email"].search(user):
                f.add("auth0_disposable_or_probe_signup", user, ts, ip=ip, type=t, disposable=domain in disposable)
        if t in ("seccft", "feccft"):
            cc[ip].append((ts, ev.get("client_id")))
        if t == "seccft":
            exchanges.append((ts, ev.get("client_id"), ip))
        if t == "mgmt_api_read":
            f.add("auth0_management_secret_read", ev.get("client_name") or ev.get("client_id") or ip, ts, ip=ip)
            reads.append(ts)
        if t == "sapi":
            req = get(ev, "details.request", {}) or {}
            path, method = req.get("path") or "", (req.get("method") or "").lower()
            if (method == "post" and path == "/api/v2/users") or RX["auth0_mfa_path"].search(path):
                f.add("auth0_management_user_or_mfa_change", path, ts, method=method, ip=ip)
    for ip, rows in cc.items():
        n, vals, start = sliding_distinct(rows, timedelta(minutes=10))
        if n >= th["probe_clients"]:
            f.add("auth0_client_credentials_spray", ip, start, clients=n, client_list=vals)
    for rtime in sorted(r for r in reads if r):
        later = {c for t, c, _ in exchanges if t and rtime <= t <= rtime + timedelta(hours=24)}
        if len(later) >= 3:
            f.add("auth0_secret_read_then_m2m", "tenant", rtime, clients=sorted(c for c in later if c))
            break


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Offline O-UNC-103 hunt over Okta System Log and Auth0 log exports.")
    ap.add_argument("files", nargs="+", type=Path, help="JSON array or JSON Lines files")
    ap.add_argument("--admins", type=Path, help="text file, one privileged Okta login per line")
    ap.add_argument("--disposable", type=Path, help="CSV with a 'domain' column (iocs/lookups/ounc103_disposable_domains.csv)")
    ap.add_argument("--table", action="store_true", help="print a readable table instead of JSON lines")
    for k, v in DEFAULTS.items():
        ap.add_argument(f"--{k.replace('_', '-')}", type=int, default=v)
    a = ap.parse_args(argv)

    disposable = set(DEFAULT_DISPOSABLE)
    if a.disposable:
        import csv
        with a.disposable.open(encoding="utf-8") as fh:
            disposable |= {r["domain"].strip().lower() for r in csv.DictReader(fh) if r.get("domain")}
    admins = set()
    if a.admins:
        admins = {line.strip().lower() for line in a.admins.read_text(encoding="utf-8").splitlines() if line.strip()}
    th = {k: getattr(a, k) for k in DEFAULTS}

    okta, auth0 = [], []
    for p in a.files:
        try:
            evs = load_events(p)
        except (OSError, json.JSONDecodeError) as e:
            print(f"cannot read {p}: {e}", file=sys.stderr)
            return 2
        for ev in evs:
            (okta if "eventType" in ev else auth0 if "type" in ev else []).append(ev)

    f = Findings()
    okta_checks(okta, f, disposable, admins, th)
    auth0_checks(auth0, f, disposable, th)

    for item in sorted(f.items, key=lambda x: (x["check"], str(x["time"]))):
        if a.table:
            extra = ", ".join(f"{k}={v}" for k, v in item.items() if k not in ("check", "key", "time"))
            print(f"{item['check']:<40} {str(item['key'])[:40]:<40} {item['time'] or '-':<26} {extra}")
        else:
            print(json.dumps(item, default=str))
    print(f"# {len(okta)} Okta events, {len(auth0)} Auth0 events, {len(f.items)} findings", file=sys.stderr)
    return 1 if f.items else 0


if __name__ == "__main__":
    sys.exit(main())
