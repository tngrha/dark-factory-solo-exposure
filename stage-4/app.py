from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from functools import cmp_to_key
from copy import deepcopy
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DATA_DIR = os.environ.get("DATA_DIR", "/data")
STATE_PATH = os.path.join(DATA_DIR, "state.json")
LOCK = threading.RLock()

ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
PKG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
ECOSYSTEM_SET = set(ECOSYSTEMS)
NUM = r"(?:0|[1-9][0-9]{0,8})"
PLAIN_RE = re.compile(rf"^{NUM}\.{NUM}\.{NUM}$")
WREN_RE = re.compile(
    rf"^({NUM})\.({NUM})\.({NUM})"
    rf"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    rf"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
HERON_RE = re.compile(
    rf"^(?:({NUM})!)?({NUM}(?:\.{NUM}){{0,4}})"
    rf"(?:(a|b|rc)({NUM})|\.(post|dev)({NUM}))?$"
)
CRANE_RE = re.compile(rf"^(?:({NUM}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?$")


def pkg_key(ecosystem, package):
    return f"{ecosystem}/{package}"


def pkg_of(key):
    eco, name = key.split("/", 1)
    return eco, name


def norm_ecosystem(v):
    if v is None:
        return "plain"
    if isinstance(v, str) and v in ECOSYSTEM_SET:
        return v
    return None


def now_state():
    return {
        "version": 4,
        "highest_day": 0,
        "as_of_floor": 0,
        "known_floor": 0,
        "scan_floor": 0,
        "next_seq": 0,
        "accept_order": [],  # [{seq, day}] every accepted state-changing request, in acceptance order
        "teams": {},  # team_id -> {team_id, token}
        "deployments": {},  # dep_id -> {deployment_id, team_id, criticality, windows, packages:[{ecosystem,package,version}], last_scan_day, changes:[{day,seq,criticality?,windows?}], scan_history:[{day,seq,packages}]}
        "tokens": {  # token -> {kind:'feed'|'scanner'|'ops'|'team', team_id?}
        },
        "token_held": [],  # list of tokens ever held
        "releases": {},  # pkg_key -> {version text: day}
        "release_requires": {},  # pkg_key -> {version text: [{package, range}]}
        "advisories": {},  # advisory_id -> advisory
        "plans": {},  # day(str) -> plan
        "idempotency": {},  # caller -> {key: {method,path,body_hash,status,body}}
        "exposure_instances": [],  # legacy from earlier exports; exposures are derived from history
        "yanks": [],  # {ecosystem,package,version,day}
        "freezes": [],  # {deployment_id,from,until,day}
        "acceptances": [],  # {deployment_id,advisory_id,from,until,day,seq}
    }


STATE = now_state()


def save_state():
    os.makedirs(DATA_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=DATA_DIR, prefix="state.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(STATE, f, separators=(",", ":"), ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, STATE_PATH)
        dfd = os.open(DATA_DIR, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def load_state():
    global STATE
    if not os.path.exists(STATE_PATH):
        STATE = now_state()
        save_state()
        return
    with open(STATE_PATH, "r", encoding="utf-8") as f:
        STATE = json.load(f)


def json_clone(x):
    return json.loads(json.dumps(x))


def fail(status, code, message=None):
    return status, {"error": {"code": code, "message": message or code}}


def refusal(status, code, message=None):
    status, payload = fail(status, code, message)
    return status, payload, None


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _crane_runs(s):
    runs = []
    i = 0
    n = len(s)
    expect_digits = False
    while i < n or not runs:
        if expect_digits:
            j = i
            while j < n and s[j].isdigit():
                j += 1
            runs.append(s[i:j])
            i = j
        else:
            j = i
            while j < n and not s[j].isdigit():
                j += 1
            runs.append(s[i:j])
            i = j
        expect_digits = not expect_digits
        if i >= n and len(runs) % 2 == 0:
            runs.append("")
            break
    return runs


def _crane_non_digit_cmp(a, b):
    # ~ < end-of-run < letter < . < +
    def rank(ch, end):
        if ch == "~":
            return 0
        if end:
            return 1
        if ch.isalpha():
            return 2
        if ch == ".":
            return 3
        return 4  # "+"

    i = 0
    while True:
        ca = a[i] if i < len(a) else None
        cb = b[i] if i < len(b) else None
        if ca is None and cb is None:
            return 0
        ra = rank(ca, ca is None)
        rb = rank(cb, cb is None)
        if ra != rb:
            return -1 if ra < rb else 1
        if ca is None or cb is None:
            return 0
        if ca != cb:
            return -1 if ca < cb else 1
        i += 1


def _crane_part_cmp(a, b):
    ra = _crane_runs(a)
    rb = _crane_runs(b)
    for i in range(max(len(ra), len(rb))):
        x = ra[i] if i < len(ra) else ""
        y = rb[i] if i < len(rb) else ""
        if i % 2 == 0:
            c = _crane_non_digit_cmp(x, y)
        else:
            xi = int(x) if x else 0
            yi = int(y) if y else 0
            c = (xi > yi) - (xi < yi)
        if c:
            return c
    return 0


def parse_version(s, ecosystem="plain"):
    if not isinstance(s, str) or len(s) > 64:
        return None
    if ecosystem == "plain":
        if not PLAIN_RE.match(s):
            return None
        a, b, c = s.split(".")
        return (int(a), int(b), int(c))
    if ecosystem == "wren":
        m = WREN_RE.match(s)
        if not m:
            return None
        pre = None
        if m.group(4) is not None:
            pre = []
            for ident in m.group(4).split("."):
                if ident.isdigit():
                    if not re.fullmatch(NUM, ident):
                        return None
                    pre.append((0, int(ident)))
                else:
                    pre.append((1, ident))
            pre = tuple(pre)
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre)
    if ecosystem == "heron":
        m = HERON_RE.match(s)
        if not m:
            return None
        epoch = int(m.group(1)) if m.group(1) is not None else 0
        release = tuple(int(x) for x in m.group(2).split("."))
        if m.group(3) is not None:
            rank = {"a": 1, "b": 2, "rc": 3}[m.group(3)]
            snum = int(m.group(4))
        elif m.group(5) is not None:
            rank = 5 if m.group(5) == "post" else 0
            snum = int(m.group(6))
        else:
            rank, snum = 4, 0
        return (epoch, release, rank, snum)
    if ecosystem == "crane":
        m = CRANE_RE.match(s)
        if not m:
            return None
        epoch = int(m.group(1)) if m.group(1) is not None else 0
        upstream = m.group(2)
        revision = m.group(3) if m.group(3) is not None else "0"
        for part in (upstream, revision):
            if re.search(r"[0-9]{10}", part):
                return None
        return (epoch, upstream, revision)
    return None


def cmp_version(ecosystem, a, b):
    if ecosystem == "plain":
        return (a > b) - (a < b)
    if ecosystem == "wren":
        if a[:3] != b[:3]:
            return (a[:3] > b[:3]) - (a[:3] < b[:3])
        pa, pb = a[3], b[3]
        if pa is None or pb is None:
            if pa is None and pb is None:
                return 0
            return 1 if pa is None else -1
        for i in range(min(len(pa), len(pb))):
            ka, va = pa[i]
            kb, vb = pb[i]
            if ka != kb:
                return 1 if ka == 0 else -1  # numeric is newer than alphanumeric
            if va != vb:
                return (va > vb) - (va < vb)
        return (len(pa) > len(pb)) - (len(pa) < len(pb))
    if ecosystem == "heron":
        if a[0] != b[0]:
            return (a[0] > b[0]) - (a[0] < b[0])
        ra, rb = a[1], b[1]
        for i in range(max(len(ra), len(rb))):
            x = ra[i] if i < len(ra) else 0
            y = rb[i] if i < len(rb) else 0
            if x != y:
                return (x > y) - (x < y)
        if a[2] != b[2]:
            return (a[2] > b[2]) - (a[2] < b[2])
        return (a[3] > b[3]) - (a[3] < b[3])
    if ecosystem == "crane":
        if a[0] != b[0]:
            return (a[0] > b[0]) - (a[0] < b[0])
        c = _crane_part_cmp(a[1], b[1])
        if c:
            return c
        return _crane_part_cmp(a[2], b[2])
    return 0


def same_version(ecosystem, a, b):
    return cmp_version(ecosystem, a, b) == 0


def version_in_range(ecosystem, v, r):
    if isinstance(v, str):
        v = parse_version(v, ecosystem)
    intro = r["introduced"]
    fixed = r["fixed"]
    if intro is not None and isinstance(intro, str):
        intro = parse_version(intro, ecosystem)
    if fixed is not None and isinstance(fixed, str):
        fixed = parse_version(fixed, ecosystem)
    if v is None:
        return False
    if intro is not None and cmp_version(ecosystem, v, intro) < 0:
        return False
    if fixed is not None and cmp_version(ecosystem, v, fixed) >= 0:
        return False
    return True


def validate_version_field(s, ecosystem="plain"):
    return parse_version(s, ecosystem)


def normalize_requires(requires, ecosystem, own_package):
    if requires is None:
        requires = []
    if not isinstance(requires, list) or len(requires) > 10:
        return None, fail(422, "validation_failed")
    seen = set()
    out = []
    for r in requires:
        if not isinstance(r, dict) or not reject_unknown(r, {"package", "range"}):
            return None, fail(422, "validation_failed")
        if "package" not in r or "range" not in r:
            return None, fail(422, "validation_failed")
        pname = r["package"]
        if not isinstance(pname, str) or not PKG_RE.match(pname):
            return None, fail(422, "validation_failed")
        if pname == own_package or pname in seen:
            return None, fail(422, "validation_failed")
        seen.add(pname)
        rng = r["range"]
        if not isinstance(rng, dict) or not reject_unknown(rng, {"introduced", "fixed"}):
            return None, fail(422, "validation_failed")
        if "introduced" not in rng or "fixed" not in rng:
            return None, fail(422, "validation_failed")
        intro = rng["introduced"]
        fixed = rng["fixed"]
        it = None if intro is None else parse_version(intro, ecosystem)
        ft = None if fixed is None else parse_version(fixed, ecosystem)
        if intro is not None and it is None:
            return None, fail(422, "validation_failed")
        if fixed is not None and ft is None:
            return None, fail(422, "validation_failed")
        if it is not None and ft is not None and cmp_version(ecosystem, it, ft) >= 0:
            return None, fail(422, "validation_failed")
        out.append({"package": pname, "range": {"introduced": intro, "fixed": fixed}})
    return out, None


def normalize_ranges(ranges, ecosystem):
    if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
        return None, fail(422, "validation_failed")
    norm = []
    for r in ranges:
        if not isinstance(r, dict) or not reject_unknown(r, {"introduced", "fixed"}):
            return None, fail(422, "validation_failed")
        if "introduced" not in r or "fixed" not in r:
            return None, fail(422, "validation_failed")
        intro = r["introduced"]
        fixed = r["fixed"]
        it = None if intro is None else parse_version(intro, ecosystem)
        ft = None if fixed is None else parse_version(fixed, ecosystem)
        if intro is not None and it is None:
            return None, fail(422, "validation_failed")
        if fixed is not None and ft is None:
            return None, fail(422, "validation_failed")
        if it is not None and ft is not None and cmp_version(ecosystem, it, ft) >= 0:
            return None, fail(422, "validation_failed")
        norm.append({"introduced": intro, "fixed": fixed})
    return norm, None


def expect_object(x):
    return isinstance(x, dict)


def reject_unknown(obj, allowed):
    if not isinstance(obj, dict):
        return False
    return set(obj.keys()).issubset(set(allowed))


def get_bearer(headers):
    auth = headers.get("Authorization")
    if not auth:
        return None, False
    if not auth.startswith("Bearer "):
        return None, True
    token = auth[len("Bearer "):]
    if not token:
        return None, True
    return token, True


def caller_from_token(token):
    info = STATE["tokens"].get(token)
    if not info:
        return None
    return info


def caller_scope(caller):
    if caller["kind"] == "team":
        return f"team:{caller['team_id']}"
    return caller["kind"]


def body_hash(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def normalize_int_field(name, v, min_v=None, max_v=None):
    if not is_int(v):
        return None
    if min_v is not None and v < min_v:
        return None
    if max_v is not None and v > max_v:
        return None
    return v


def parse_reset_body(body):
    if not expect_object(body):
        return None, fail(422, "validation_failed")
    allowed = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if not reject_unknown(body, allowed):
        return None, fail(422, "validation_failed")
    for k in allowed:
        if k not in body:
            return None, fail(422, "validation_failed")
    teams = body["teams"]
    deployments = body["deployments"]
    feed_token = body["feed_token"]
    scanner_token = body["scanner_token"]
    ops_token = body["ops_token"]
    if not isinstance(teams, list) or not isinstance(deployments, list):
        return None, fail(422, "validation_failed")
    if not all(isinstance(t, str) and t for t in [feed_token, scanner_token, ops_token]):
        return None, fail(422, "validation_failed")
    seen_team_ids = set()
    seen_tokens = set([feed_token, scanner_token, ops_token])
    if len(seen_tokens) != 3:
        return None, fail(422, "validation_failed")
    norm_teams = []
    for t in teams:
        if not expect_object(t) or not reject_unknown(t, {"team_id", "token"}):
            return None, fail(422, "validation_failed")
        if "team_id" not in t or "token" not in t:
            return None, fail(422, "validation_failed")
        team_id = t["team_id"]
        token = t["token"]
        if not isinstance(team_id, str) or not ID_RE.match(team_id):
            return None, fail(422, "validation_failed")
        if not isinstance(token, str) or not token:
            return None, fail(422, "validation_failed")
        if team_id in seen_team_ids or token in seen_tokens:
            return None, fail(422, "validation_failed")
        seen_team_ids.add(team_id)
        seen_tokens.add(token)
        norm_teams.append({"team_id": team_id, "token": token})
    seen_dep_ids = set()
    norm_deps = []
    for d in deployments:
        if not expect_object(d) or not reject_unknown(d, {"deployment_id", "team_id", "criticality", "windows"}):
            return None, fail(422, "validation_failed")
        for k in ["deployment_id", "team_id", "criticality", "windows"]:
            if k not in d:
                return None, fail(422, "validation_failed")
        dep_id = d["deployment_id"]
        team_id = d["team_id"]
        crit = d["criticality"]
        windows = d["windows"]
        if not isinstance(dep_id, str) or not ID_RE.match(dep_id):
            return None, fail(422, "validation_failed")
        if not isinstance(team_id, str) or not ID_RE.match(team_id):
            return None, fail(422, "validation_failed")
        if dep_id in seen_dep_ids:
            return None, fail(422, "validation_failed")
        if not is_int(crit) or crit < 1 or crit > 5:
            return None, fail(422, "validation_failed")
        if not isinstance(windows, list) or len(windows) == 0:
            return None, fail(422, "validation_failed")
        seen_w = set()
        norm_w = []
        for w in windows:
            if not is_int(w) or w < 0 or w > 6:
                return None, fail(422, "validation_failed")
            if w in seen_w:
                return None, fail(422, "validation_failed")
            seen_w.add(w)
            norm_w.append(w)
        if team_id not in seen_team_ids:
            return None, fail(422, "validation_failed")
        seen_dep_ids.add(dep_id)
        norm_deps.append({
            "deployment_id": dep_id,
            "team_id": team_id,
            "criticality": crit,
            "windows": norm_w,
            "packages": [],
            "last_scan_day": None,
            "changes": [],
            "scan_history": [],
        })
    return {
        "teams": norm_teams,
        "deployments": norm_deps,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }, None


def apply_reset(parsed):
    st = now_state()
    for t in parsed["teams"]:
        st["teams"][t["team_id"]] = {"team_id": t["team_id"], "token": t["token"]}
        st["tokens"][t["token"]] = {"kind": "team", "team_id": t["team_id"]}
        st["token_held"].append(t["token"])
    for d in parsed["deployments"]:
        st["deployments"][d["deployment_id"]] = d
    st["tokens"][parsed["feed_token"]] = {"kind": "feed"}
    st["tokens"][parsed["scanner_token"]] = {"kind": "scanner"}
    st["tokens"][parsed["ops_token"]] = {"kind": "ops"}
    for tok in [parsed["feed_token"], parsed["scanner_token"], parsed["ops_token"]]:
        st["token_held"].append(tok)
    return st


def ensure_loaded():
    # lazy load in worker process
    pass


def process_idempotent(caller, key, method, path, body, compute):
    scope = caller_scope(caller)
    recs = STATE["idempotency"].setdefault(scope, {})
    fp = json_clone(body)
    if key in recs:
        rec = recs[key]
        if rec["path"] == path and rec["body_hash"] == json.dumps(fp, sort_keys=True, separators=(",", ":"), ensure_ascii=False):
            return rec["status"], json_clone(rec["body"])
        return fail(409, "idempotency_key_reuse")
    mut_day.set(None)
    mut_seq.set(None)
    status, payload, mutate = compute()
    recs[key] = {
        "path": path,
        "body_hash": json.dumps(fp, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
        "status": status,
        "body": json_clone(payload),
    }
    if mutate is not None:
        sq = None
        if status in (200, 201):
            sq = STATE["next_seq"]
            STATE["next_seq"] = sq + 1
            mut_seq.set(sq)
        mutate()
        if sq is not None:
            d = mut_day.get()
            STATE["accept_order"].append({"seq": sq, "day": d if d is not None else 0})
    if status in (200, 201):
        d = mut_day.get()
        if d is not None and d > STATE["highest_day"]:
            STATE["highest_day"] = d
    save_state()
    return status, payload


class DayHolder:
    def __init__(self):
        self.val = None

    def set(self, d):
        self.val = d

    def get(self):
        return self.val


mut_day = DayHolder()
mut_seq = DayHolder()


def check_stale(day):
    if day < STATE["highest_day"]:
        return fail(409, "stale_time")
    return None


def dep_current(dep, day):
    crit = dep["criticality"]
    windows = dep["windows"]
    changes = sorted(dep.get("changes") or [], key=lambda c: (c["day"], c.get("seq", 0)))
    for ch in changes:
        if ch["day"] <= day:
            if "criticality" in ch:
                crit = ch["criticality"]
            if "windows" in ch:
                windows = ch["windows"]
    return crit, windows


def release_text_for(pkgkey, ver_text):
    eco, _ = pkg_of(pkgkey)
    vt = parse_version(ver_text, eco)
    if vt is None:
        return None
    for text in STATE["releases"].get(pkgkey, {}):
        if same_version(eco, vt, parse_version(text, eco)):
            return text
    return None


def is_yanked(pkgkey, ver_text):
    eco, _ = pkg_of(pkgkey)
    vt = parse_version(ver_text, eco)
    if vt is None:
        return False
    for y in STATE["yanks"]:
        if pkg_key(y["ecosystem"], y["package"]) == pkgkey and same_version(eco, vt, parse_version(y["version"], eco)):
            return True
    return False


def is_frozen(dep_id, day):
    return any(f["deployment_id"] == dep_id and f["from"] <= day <= f["until"] for f in STATE["freezes"])


def requires_for(pkgkey, ver_text):
    rel_text = release_text_for(pkgkey, ver_text)
    if rel_text is None:
        return []
    return STATE.get("release_requires", {}).get(pkgkey, {}).get(rel_text, [])


def dep_run_map(packages):
    return {pkg_key(p.get("ecosystem", "plain"), p["package"]): p["version"] for p in packages}


def packages_in_order(packages):
    return sorted(packages, key=lambda p: (p.get("ecosystem", "plain"), p["package"]))


def via_map(packages):
    run = dep_run_map(packages)
    order = sorted(run.keys(), key=lambda k: pkg_of(k))
    incoming = {k: set() for k in run}
    rev = {k: [] for k in run}
    for x in run:
        eco = pkg_of(x)[0]
        for req in requires_for(x, run[x]):
            rk = pkg_key(eco, req["package"])
            if rk in run and rk != x:
                incoming[rk].add(x)
                rev[rk].append(x)
    tops = set(k for k in order if not incoming[k])
    result = {}
    for t in run:
        seen = set()
        stack = [t]
        while stack:
            cur = stack.pop()
            for pre in rev[cur]:
                if pre not in seen:
                    seen.add(pre)
                    stack.append(pre)
        if t in tops:
            seen.add(t)
        result[t] = [pkg_of(k)[1] for k in order if k in seen and k in tops]
    return result


def dep_packages_at(dep, day, cut=None):
    chosen = None
    for h in dep.get("scan_history") or []:
        if h["day"] <= day and (cut is None or h.get("seq", 0) < cut):
            if chosen is None or (h["day"], h.get("seq", 0)) > (chosen["day"], chosen.get("seq", 0)):
                chosen = h
    if chosen is None:
        return []
    return chosen["packages"]


def highest_scan_day(dep):
    days = [h["day"] for h in dep.get("scan_history") or []]
    return max(days) if days else None


def advisory_at(adv, day, cut=None):
    revs = [r for r in adv.get("revisions") or []
            if r["day"] <= day and (cut is None or r.get("seq", 0) < cut)]
    revs.sort(key=lambda r: (r["day"], r.get("seq", 0)))
    ranges = None
    severity = None
    published = None
    for r in revs:
        if r["kind"] == "publish":
            ranges = json_clone(r.get("ranges"))
            severity = r.get("severity")
            published = r["day"]
        elif r["kind"] == "amend":
            if "ranges" in r:
                ranges = json_clone(r["ranges"])
            if "severity" in r:
                severity = r["severity"]
        else:
            ranges = None
    if published is None:
        return None
    return {"ranges": ranges, "severity": severity, "published_day": published}


def exploited_day_at(adv, day_read, cut=None):
    flags = [f for f in adv.get("exploited_flags") or [] if cut is None or f.get("seq", 0) < cut]
    if not flags:
        return None
    flags.sort(key=lambda f: f.get("seq", 0))
    ed = flags[-1]["exploited_day"]
    return ed if ed <= day_read else None


def holds_now(packages, ranges, ecosystem, pk):
    if not ranges or pk not in packages:
        return False
    pv = parse_version(packages[pk], ecosystem)
    if pv is None:
        return False
    return any(version_in_range(ecosystem, pv, r) for r in ranges)


def pair_exposure(dep, adv, day_read, cut=None):
    pk = pkg_key(adv["ecosystem"], adv["package"])
    scans = [h for h in dep.get("scan_history") or []
             if h["day"] <= day_read and (cut is None or h.get("seq", 0) < cut)]
    revs = [r for r in adv.get("revisions") or []
            if r["day"] <= day_read and (cut is None or r.get("seq", 0) < cut)]
    events = [(h["day"], h.get("seq", 0), 0, h) for h in scans]
    events += [(r["day"], r.get("seq", 0), 1, r) for r in revs]
    events.sort(key=lambda x: (x[0], x[1]))
    packages = {}
    ranges = None
    held = False
    opened = None
    for day, _seq, typ, ev in events:
        if typ == 0:
            packages = dep_run_map(ev["packages"])
        elif ev["kind"] == "publish":
            ranges = ev.get("ranges")
        elif ev["kind"] == "amend":
            if "ranges" in ev:
                ranges = ev["ranges"]
        else:
            ranges = None
        now = holds_now(packages, ranges, adv["ecosystem"], pk)
        if now and not held:
            held = True
            opened = day
        elif not now and held:
            held = False
            opened = None
    if not held:
        return None
    return {"opened_day": opened, "version": packages.get(pk)}


def acceptance_until(dep_id, adv_id, day, cut=None):
    best = None
    for a in STATE.get("acceptances") or []:
        if a["deployment_id"] == dep_id and a["advisory_id"] == adv_id:
            if a["from"] <= day <= a["until"] and (cut is None or a.get("seq", 0) < cut):
                if best is None or a["until"] > best:
                    best = a["until"]
    return best


def is_accepted(dep_id, adv_id, day, cut=None):
    return acceptance_until(dep_id, adv_id, day, cut) is not None


def known_cut(known):
    for ev in STATE.get("accept_order") or []:
        if ev["day"] > known:
            return ev["seq"]
    return None


def fleet_at(day_read, cut=None):
    result = []
    adv_state = {}
    for adv_id, adv in STATE["advisories"].items():
        st = advisory_at(adv, day_read, cut)
        if st is None or not st["ranges"]:
            continue
        adv_state[adv_id] = st
    by_pkg = {}
    for adv_id in adv_state:
        adv = STATE["advisories"][adv_id]
        by_pkg.setdefault(pkg_key(adv["ecosystem"], adv["package"]), []).append(adv_id)
    for dep_id, dep in STATE["deployments"].items():
        pkgs = dep_packages_at(dep, day_read, cut)
        if not pkgs:
            continue
        run = dep_run_map(pkgs)
        vm = None
        for pk in run:
            for adv_id in by_pkg.get(pk, []):
                adv = STATE["advisories"][adv_id]
                pe = pair_exposure(dep, adv, day_read, cut)
                if pe is None:
                    continue
                if vm is None:
                    vm = via_map(pkgs)
                st = adv_state[adv_id]
                fix_by = pe["opened_day"] + severity_fix_by(0, st["severity"])
                accepted = acceptance_until(dep_id, adv_id, day_read, cut)
                result.append({
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "ecosystem": adv["ecosystem"],
                    "package": adv["package"],
                    "version": pe["version"],
                    "via": vm.get(pk, []),
                    "opened_day": pe["opened_day"],
                    "fix_by": fix_by,
                    "exploited": exploited_day_at(adv, day_read, cut) is not None,
                    "overdue": day_read > fix_by and accepted is None,
                    "accepted_until": accepted,
                })
    result.sort(key=lambda x: (x["deployment_id"], x["advisory_id"]))
    return result


AS_OF_ABSENT = object()


def version_list(pkgkey):
    eco, _ = pkg_of(pkgkey)
    out = []
    for t in STATE["releases"].get(pkgkey, {}):
        pv = parse_version(t, eco)
        if pv is not None:
            out.append((pv, t))
    out.sort(key=cmp_to_key(lambda x, y: cmp_version(eco, x[0], y[0])))
    return out


def dep_version_map(dep):
    return {pkg_key(p.get("ecosystem", "plain"), p["package"]): p["version"] for p in dep["packages"]}


def slots_used(upgrades):
    reps = []
    n = 0
    for u in upgrades:
        eco = u["ecosystem"]
        pk = pkg_key(eco, u["package"])
        pv = parse_version(u["version"], eco)
        if eco == "plain":
            n += 1
        else:
            if not any(k == pk and same_version(eco, pv, x) for (k, x) in reps):
                reps.append((pk, pv))
                n += 1
    return n


def upgrades_by_dep(upgrades):
    out = {}
    for u in upgrades:
        out.setdefault(u["deployment_id"], []).append(u)
    return out


def post_versions(dep, ups):
    m = dep_version_map(dep)
    for u in ups:
        m[pkg_key(u["ecosystem"], u["package"])] = u["version"]
    return m


def rule3_ok(upgrades, day, slots):
    seen = set()
    by_dep = upgrades_by_dep(upgrades)
    for dep_id, ups in by_dep.items():
        dep = STATE["deployments"].get(dep_id)
        if dep is None:
            return False
        _crit, windows = dep_current(dep, day)
        if day % 7 not in windows:
            return False
        cur = dep_version_map(dep)
        for u in ups:
            eco = u["ecosystem"]
            pk = pkg_key(eco, u["package"])
            if (dep_id, pk) in seen:
                return False
            seen.add((dep_id, pk))
            if pk not in cur:
                return False
            pv = parse_version(u["version"], eco)
            cv = parse_version(cur[pk], eco)
            if pv is None or cv is None or cmp_version(eco, pv, cv) <= 0:
                return False
            if is_yanked(pk, u["version"]):
                return False
    if slots_used(upgrades) > slots:
        return False
    for dep_id, ups in by_dep.items():
        dep = STATE["deployments"][dep_id]
        post = post_versions(dep, ups)
        up_keys = set(pkg_key(u["ecosystem"], u["package"]) for u in ups)
        for pk in up_keys:
            eco = pkg_of(pk)[0]
            for req in requires_for(pk, post[pk]):
                rk = pkg_key(eco, req["package"])
                if rk not in post or not version_in_range(eco, post[rk], req["range"]):
                    return False
        for x, xv in post.items():
            eco = pkg_of(x)[0]
            for req in requires_for(x, xv):
                tk = pkg_key(eco, req["package"])
                if tk in up_keys and not version_in_range(eco, post[tk], req["range"]):
                    return False
    return True


def upgrade_closes(e, ups):
    adv = STATE["advisories"][e["advisory_id"]]
    eco = adv["ecosystem"]
    pk = pkg_key(eco, adv["package"])
    dep = STATE["deployments"][e["deployment_id"]]
    post = post_versions(dep, ups)
    if pk not in post:
        return False
    pv = parse_version(post[pk], eco)
    if pv is None:
        return False
    return not any(version_in_range(eco, pv, r) for r in adv["ranges"])


def find_closing_set(e, plan, day, slots, max_depth=None, budget=20000):
    if is_accepted(e["deployment_id"], e["advisory_id"], day):
        return None
    dep_id = e["deployment_id"]
    dep = STATE["deployments"][dep_id]
    adv = STATE["advisories"][e["advisory_id"]]
    eco = adv["ecosystem"]
    target = pkg_key(eco, adv["package"])
    plan_for_dep = [u for u in plan if u["deployment_id"] == dep_id]
    planned = set(pkg_key(u["ecosystem"], u["package"]) for u in plan_for_dep)
    cur = dep_version_map(dep)
    if target in planned or target not in cur:
        return None
    curpv = parse_version(cur[target], eco)
    starts = []
    for pv, vtext in version_list(target):
        if curpv is not None and cmp_version(eco, pv, curpv) <= 0:
            continue
        if is_yanked(target, vtext):
            continue
        if any(version_in_range(eco, pv, r) for r in adv["ranges"]):
            continue
        starts.append(vtext)
    counter = [budget]

    def mk(pk, vtext):
        return {"deployment_id": dep_id, "ecosystem": pkg_of(pk)[0], "package": pkg_of(pk)[1], "version": vtext}

    def candidates(pk):
        if pk not in cur or pk in planned:
            return []
        ceco = pkg_of(pk)[0]
        cpv = parse_version(cur[pk], ceco)
        out = []
        for pv, vtext in version_list(pk):
            if cpv is not None and cmp_version(ceco, pv, cpv) <= 0:
                continue
            if is_yanked(pk, vtext):
                continue
            if pk == target and any(version_in_range(ceco, pv, r) for r in adv["ranges"]):
                continue
            out.append((pv, vtext))
        return out

    def violations(combined):
        post = post_versions(dep, combined)
        up_keys = set(pkg_key(u["ecosystem"], u["package"]) for u in combined)
        out = []
        for pk in up_keys:
            ceco = pkg_of(pk)[0]
            for req in requires_for(pk, post[pk]):
                rk = pkg_key(ceco, req["package"])
                if rk not in post or not version_in_range(ceco, post[rk], req["range"]):
                    out.append(("require", pk, req))
        for x, xv in post.items():
            ceco = pkg_of(x)[0]
            for req in requires_for(x, xv):
                tk = pkg_key(ceco, req["package"])
                if tk in up_keys and not version_in_range(ceco, post[tk], req["range"]):
                    out.append(("on", x, req, tk))
        return out

    def dfs(S, depth_left):
        if counter[0] <= 0:
            return None
        counter[0] -= 1
        combined = plan_for_dep + [mk(pk, v) for pk, v in S.items()]
        full = plan + [mk(pk, v) for pk, v in S.items()]
        if rule3_ok(full, day, slots) and upgrade_closes(e, combined):
            return dict(S)
        if depth_left <= 0:
            return None
        if slots_used(full) > slots:
            return None
        viols = violations(combined)
        if not viols:
            return None
        v = viols[0]
        expanders = []
        if v[0] == "require":
            _k, pk, req = v
            ceco = pkg_of(pk)[0]
            rk = pkg_key(ceco, req["package"])
            for pv, vtext in candidates(rk):
                if version_in_range(ceco, pv, req["range"]):
                    expanders.append((rk, vtext))
        else:
            _k, x, req, tk = v
            ceco = pkg_of(x)[0]
            for pv, vtext in candidates(x):
                post = post_versions(dep, combined + [mk(x, vtext)])
                ok = True
                for r2 in requires_for(x, vtext):
                    tk2 = pkg_key(ceco, r2["package"])
                    if tk2 == tk and not version_in_range(ceco, post[tk2], r2["range"]):
                        ok = False
                if ok:
                    expanders.append((x, vtext))
            for pv, vtext in candidates(tk):
                if version_in_range(ceco, pv, req["range"]):
                    expanders.append((tk, vtext))
        for pk, vtext in expanders:
            if pk in S:
                old = S[pk]
                S[pk] = vtext
                res = dfs(S, depth_left - 1)
                S[pk] = old
            else:
                S[pk] = vtext
                res = dfs(S, depth_left - 1)
                del S[pk]
            if res is not None:
                return res
        return None

    depth_cap = max_depth if max_depth is not None else len(cur) + 2
    for depth in range(1, depth_cap + 1):
        for start in starts:
            counter[0] = budget
            res = dfs({target: start}, depth - 1)
            if res is not None:
                return [mk(pk, v) for pk, v in res.items()]
    return None


def severity_fix_by(opened_day, severity):
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def open_exposures(day=None):
    return fleet_at(STATE["highest_day"])


def exposure_weight(exp, day, cut=None):
    dep = STATE["deployments"][exp["deployment_id"]]
    adv = STATE["advisories"][exp["advisory_id"]]
    if is_accepted(exp["deployment_id"], exp["advisory_id"], day, cut):
        return 0
    crit, _ = dep_current(dep, day)
    st = advisory_at(adv, day, cut)
    severity = st["severity"] if st and st["severity"] is not None else adv["severity"]
    exploited_mult = 10 if exploited_day_at(adv, day, cut) is not None else 1
    overdue_mult = 5 if day > exp["fix_by"] else 1
    return crit * severity * exploited_mult * overdue_mult


def dep_summary(dep, day):
    crit, windows = dep_current(dep, day)
    return {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": crit,
        "windows": list(windows),
        "packages": sorted(json_clone(dep["packages"]), key=lambda p: (p.get("ecosystem", "plain"), p["package"])),
        "last_scan_day": highest_scan_day(dep),
    }


def advisory_view(adv):
    return {
        "advisory_id": adv["advisory_id"],
        "ecosystem": adv["ecosystem"],
        "package": adv["package"],
        "ranges": json_clone(adv["ranges"]),
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv.get("exploited_day"),
        "amended_day": adv.get("amended_day"),
        "withdrawn_day": adv.get("withdrawn_day"),
    }


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Exposure/1.0"

    def log_message(self, fmt, *args):
        pass

    def send_json(self, status, payload):
        body = b"" if payload is None else json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
        self.send_response(status)
        if body:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def send_html(self, status, html):
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if length < 0 or length > 8 * 1024 * 1024:
            return None
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return None
        try:
            obj = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            return None
        return obj if isinstance(obj, dict) else None

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method):
        with LOCK:
            try:
                parsed = urlparse(self.path)
                path = parsed.path.rstrip("/") or "/"
                query = parse_qs(parsed.query, keep_blank_values=True)
                if method == "GET" and path == "/dashboard":
                    self.send_html(200, DASHBOARD_HTML)
                    return
                status, payload = self.dispatch(method, path, query)
            except Exception:
                status, payload = fail(500, "internal_error")
        self.send_json(status, payload)

    def dispatch(self, method, path, query):
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        if path.startswith("/_test/"):
            return self.test_endpoint(method, path)
        token, presented = get_bearer(self.headers)
        if not presented or token not in STATE["tokens"]:
            return fail(401, "unauthenticated")
        caller = STATE["tokens"][token]
        if method == "GET" and path == "/deployments/":
            return fail(404, "not_found")
        m = re.fullmatch(r"/deployments/([^/]+)/scans", path)
        if m and method == "POST":
            return self.scan(caller, m.group(1))
        m = re.fullmatch(r"/deployments/([^/]+)/changes", path)
        if m and method == "POST":
            return self.change(caller, m.group(1))
        m = re.fullmatch(r"/deployments/([^/]+)", path)
        if m and method == "GET":
            return self.get_deployment(caller, m.group(1), query)
        m = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
        if m and method == "POST":
            return self.exploited(caller, m.group(1))
        m = re.fullmatch(r"/advisories/([^/]+)/amendments", path)
        if m and method == "POST":
            return self.amendments(caller, m.group(1))
        m = re.fullmatch(r"/advisories/([^/]+)/withdrawal", path)
        if m and method == "POST":
            return self.withdrawal(caller, m.group(1))
        m = re.fullmatch(r"/advisories/([^/]+)", path)
        if m and method == "GET":
            return self.get_advisory(caller, m.group(1))
        if method == "POST" and path == "/tokens":
            return self.tokens(caller)
        if method == "POST" and path == "/releases":
            return self.releases(caller)
        if method == "POST" and path == "/advisories":
            return self.advisories(caller)
        if method == "GET" and path == "/exposures":
            return self.exposures(caller, query)
        if method == "POST" and path == "/plans":
            return self.plans(caller)
        if method == "POST" and path == "/yanks":
            return self.yanks(caller)
        if method == "POST" and path == "/freezes":
            return self.freezes(caller)
        if method == "POST" and path == "/acceptances":
            return self.acceptances(caller)
        if method == "GET" and path == "/summary":
            return self.summary(caller, query)
        return fail(404, "not_found")

    def test_endpoint(self, method, path):
        global STATE
        if method == "POST" and path == "/_test/reset":
            body = self.read_body()
            parsed, err = parse_reset_body(body)
            if err:
                return err
            STATE = apply_reset(parsed)
            save_state()
            return 204, None
        if method == "GET" and path == "/_test/export":
            return 200, json_clone(STATE)
        if method == "POST" and path == "/_test/import":
            body = self.read_body()
            normalized = self.normalize_import(body)
            if normalized is None:
                return fail(422, "validation_failed")
            STATE = normalized
            save_state()
            return 204, None
        return fail(404, "not_found")

    def valid_export(self, doc):
        if not isinstance(doc, dict):
            return False
        ver = doc.get("version")
        base = {
            "version", "highest_day", "teams", "deployments", "tokens", "token_held",
            "releases", "advisories", "plans", "idempotency", "exposure_instances",
        }
        if ver == 1:
            required = base
        elif ver in (2, 3):
            required = base | {"yanks", "freezes"}
        elif ver == 4:
            required = base | {"yanks", "freezes", "accept_order", "acceptances",
                               "next_seq", "as_of_floor", "known_floor", "scan_floor"}
        else:
            return False
        if not required.issubset(doc.keys()):
            return False
        if not is_int(doc["highest_day"]) or doc["highest_day"] < 0:
            return False
        dict_keys = ["teams", "deployments", "tokens", "releases", "advisories", "plans", "idempotency"]
        list_keys = ["token_held", "exposure_instances"] + (["yanks", "freezes"] if ver in (2, 3, 4) else [])
        if ver == 4:
            list_keys += ["accept_order", "acceptances"]
        for k in dict_keys:
            if not isinstance(doc[k], dict):
                return False
        for k in list_keys:
            if not isinstance(doc[k], list):
                return False
        return True

    def recorded_floor(self, nd):
        days = [nd.get("highest_day", 0)]
        for dep in nd["deployments"].values():
            for h in dep.get("scan_history") or []:
                days.append(h["day"])
            for ch in dep.get("changes") or []:
                days.append(ch["day"])
        for adv in nd["advisories"].values():
            for k in ("published_day", "exploited_day", "amended_day", "withdrawn_day"):
                if adv.get(k) is not None:
                    days.append(adv[k])
            for r in adv.get("revisions") or []:
                days.append(r["day"])
            for f in adv.get("exploited_flags") or []:
                days.append(f["day"])
        for p in nd["plans"].values():
            days.append(p["day"])
        for f in nd.get("freezes") or []:
            days.extend([f["day"], f["from"], f["until"]])
        for y in nd.get("yanks") or []:
            days.append(y["day"])
        for inst in nd.get("exposure_instances") or []:
            days.append(inst["opened_day"])
            if inst.get("closed_day") is not None:
                days.append(inst["closed_day"])
        for a in nd.get("acceptances") or []:
            days.extend([a["day"], a["from"], a["until"]])
        return max(days)

    def normalize_import(self, doc):
        if not self.valid_export(doc):
            return None
        nd = json_clone(doc)
        ver = nd["version"]
        if ver == 1:
            releases = {}
            for pkg, vers in nd["releases"].items():
                releases[pkg_key("plain", pkg)] = vers
            nd["releases"] = releases
            for adv in nd["advisories"].values():
                adv["ecosystem"] = "plain"
            for dep in nd["deployments"].values():
                for p in dep.get("packages", []):
                    p["ecosystem"] = "plain"
            for inst in nd["exposure_instances"]:
                inst["ecosystem"] = "plain"
            for plan in nd["plans"].values():
                for u in plan.get("upgrades", []):
                    u["ecosystem"] = "plain"
            nd["yanks"] = []
            nd["freezes"] = []
            nd["release_requires"] = {}
            nd["as_of_floor"] = 0
            nd["acceptances"] = []
        elif ver == 2:
            nd["release_requires"] = {}
            nd["as_of_floor"] = nd["highest_day"]
            nd["acceptances"] = []
        elif ver == 3:
            nd.setdefault("release_requires", {})
            nd.setdefault("as_of_floor", 0)
            nd["acceptances"] = []
        for dep in nd["deployments"].values():
            if "scan_history" not in dep or not isinstance(dep.get("scan_history"), list):
                if dep.get("last_scan_day") is not None:
                    dep["scan_history"] = [{"day": dep["last_scan_day"], "packages": json_clone(dep.get("packages", []))}]
                else:
                    dep["scan_history"] = []
        # give every recorded event a sequence number, preserving recorded order
        seq = nd.get("next_seq", 0)
        for dep in nd["deployments"].values():
            for h in dep.get("scan_history") or []:
                if "seq" not in h:
                    h["seq"] = seq
                    seq += 1
            for ch in dep.get("changes") or []:
                if "seq" not in ch:
                    ch["seq"] = seq
                    seq += 1
        for adv in nd["advisories"].values():
            if "revisions" not in adv:
                revs = [{"day": adv["published_day"], "seq": seq, "kind": "publish",
                         "ranges": json_clone(adv["ranges"]), "severity": adv["severity"]}]
                seq += 1
                flags = []
                if adv.get("exploited_day") is not None:
                    flags.append({"day": adv["exploited_day"], "seq": seq,
                                  "exploited_day": adv["exploited_day"]})
                    seq += 1
                adv["revisions"] = revs
                adv["exploited_flags"] = flags
            adv.setdefault("amended_day", None)
            adv.setdefault("withdrawn_day", None)
            adv.setdefault("exploited_flags", [])
        if "accept_order" not in nd:
            events = []
            for dep in nd["deployments"].values():
                for h in dep.get("scan_history") or []:
                    events.append((h["seq"], h["day"]))
                for ch in dep.get("changes") or []:
                    events.append((ch["seq"], ch["day"]))
            for adv in nd["advisories"].values():
                for r in adv.get("revisions") or []:
                    events.append((r["seq"], r["day"]))
                for f in adv.get("exploited_flags") or []:
                    events.append((f["seq"], f["day"]))
            for a in nd.get("acceptances") or []:
                events.append((a.get("seq", seq), a["day"]))
                seq += 1
            events.sort()
            nd["accept_order"] = [{"seq": s, "day": d} for s, d in events]
        nd["next_seq"] = max(nd.get("next_seq", 0), seq)
        if ver == 3:
            floor = self.recorded_floor(nd)
            nd["as_of_floor"] = max(nd.get("as_of_floor", 0), floor)
            nd["known_floor"] = floor
            nd["scan_floor"] = floor
        nd.setdefault("known_floor", 0)
        nd.setdefault("scan_floor", 0)
        for dep in nd["deployments"].values():
            dep["packages"] = json_clone(dep_packages_at(dep, nd["highest_day"]))
            dep["last_scan_day"] = highest_scan_day(dep)
        nd["version"] = 4
        return nd

    def idempotency_key(self):
        key = self.headers.get("Idempotency-Key")
        if not isinstance(key, str) or len(key) < 1 or len(key) > 200:
            return None
        return key

    def require_body(self):
        body = self.read_body()
        if body is None:
            return None, fail(422, "validation_failed")
        return body, None

    def common_day(self, body):
        if "day" not in body:
            return None
        d = body["day"]
        if not is_int(d) or d < 0:
            return None
        return d

def process(caller, key, path, body, compute):
    return process_idempotent(caller, key, "POST", path, body, compute)


class Handler(Handler):  # noqa: F811

    def check_path_ids(self, ids):
        for ident in ids:
            if not isinstance(ident, str) or not ID_RE.match(ident):
                return fail(422, "validation_failed")
        return None

    def parse_day(self, body):
        if "day" not in body or not is_int(body["day"]) or body["day"] < 0:
            return None
        return body["day"]

    def releases(self, caller):
        if caller["kind"] != "feed":
            return fail(403, "forbidden")
        body, err = self.require_body()
        if err:
            return err
        key = self.idempotency_key()
        if key is None:
            return fail(422, "validation_failed")
        if not reject_unknown(body, {"ecosystem", "package", "version", "day", "requires"}):
            return fail(422, "validation_failed")
        if not all(k in body for k in ["package", "version", "day"]):
            return fail(422, "validation_failed")
        eco = norm_ecosystem(body.get("ecosystem"))
        if eco is None:
            return fail(422, "validation_failed")
        pkg = body["package"]
        if not isinstance(pkg, str) or not PKG_RE.match(pkg):
            return fail(422, "validation_failed")
        if parse_version(body["version"], eco) is None:
            return fail(422, "validation_failed")
        norm_requires, rerr = normalize_requires(body.get("requires", []), eco, pkg)
        if rerr:
            return rerr
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(day)
            if stale:
                return stale[0], stale[1], None
            pk = pkg_key(eco, pkg)
            vers = STATE["releases"].setdefault(pk, {})
            if release_text_for(pk, body["version"]) is not None:
                return refusal(409, "already_released")
            resp = 201, {"release": {"ecosystem": eco, "package": pkg, "version": body["version"], "day": day, "requires": json_clone(norm_requires)}}

            def mutate():
                vers[body["version"]] = day
                if norm_requires:
                    STATE.setdefault("release_requires", {}).setdefault(pk, {})[body["version"]] = json_clone(norm_requires)
                mut_day.set(day)
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)

    def advisories(self, caller):
        if caller["kind"] != "feed":
            return fail(403, "forbidden")
        body, err = self.require_body()
        if err:
            return err
        key = self.idempotency_key()
        if key is None:
            return fail(422, "validation_failed")
        allowed = {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "day"}
        if not reject_unknown(body, allowed) or not (allowed - {"ecosystem"}).issubset(body.keys()):
            return fail(422, "validation_failed")
        adv_id = body["advisory_id"]
        if not isinstance(adv_id, str) or not ID_RE.match(adv_id):
            return fail(422, "validation_failed")
        eco = norm_ecosystem(body.get("ecosystem"))
        if eco is None:
            return fail(422, "validation_failed")
        pkg = body["package"]
        if not isinstance(pkg, str) or not PKG_RE.match(pkg):
            return fail(422, "validation_failed")
        norm_ranges, rerr = normalize_ranges(body["ranges"], eco)
        if rerr:
            return rerr
        if not is_int(body["severity"]) or not (0 <= body["severity"] <= 100):
            return fail(422, "validation_failed")
        if not is_int(body["likelihood"]) or not (0 <= body["likelihood"] <= 1000):
            return fail(422, "validation_failed")
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(day)
            if stale:
                return stale[0], stale[1], None
            if adv_id in STATE["advisories"]:
                return refusal(409, "already_exists")
            adv = {
                "advisory_id": adv_id,
                "ecosystem": eco,
                "package": pkg,
                "ranges": json_clone(norm_ranges),
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
                "revisions": [{"day": day, "seq": 0, "kind": "publish",
                               "ranges": json_clone(norm_ranges), "severity": body["severity"]}],
                "exploited_flags": [],
            }
            resp = 201, {"advisory": advisory_view(adv)}

            def mutate():
                adv["revisions"][0]["seq"] = mut_seq.get()
                STATE["advisories"][adv_id] = adv
                mut_day.set(day)
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)


class Handler(Handler):  # noqa: F811

    def exploited(self, caller, adv_id):
        if caller["kind"] != "feed":
            return fail(403, "forbidden")
        err = self.check_path_ids([adv_id])
        if err:
            return err
        body, err = self.require_body()
        if err:
            return err
        key = self.idempotency_key()
        if key is None:
            return fail(422, "validation_failed")
        if not reject_unknown(body, {"day", "since"}) or "day" not in body:
            return fail(422, "validation_failed")
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        since = None
        if "since" in body:
            since = body["since"]
            if not is_int(since) or since < 0 or since > day:
                return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(day)
            if stale:
                return stale[0], stale[1], None
            adv = STATE["advisories"].get(adv_id)
            if adv is None:
                return refusal(404, "not_found")
            if adv.get("withdrawn_day") is not None:
                return refusal(409, "withdrawn")
            if adv.get("exploited_day") is not None:
                return refusal(409, "already_exploited")
            ed = since if since is not None else day
            if since is not None and since < adv["published_day"]:
                return refusal(409, "before_publication")
            resp = 200, {"advisory": advisory_view({**adv, "exploited_day": ed})}

            def mutate():
                adv["exploited_day"] = ed
                adv.setdefault("exploited_flags", []).append(
                    {"day": day, "seq": mut_seq.get(), "exploited_day": ed})
                mut_day.set(day)
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)

    def amendments(self, caller, adv_id):
        if caller["kind"] != "feed":
            return fail(403, "forbidden")
        err = self.check_path_ids([adv_id])
        if err:
            return err
        body, err = self.require_body()
        if err:
            return err
        key = self.idempotency_key()
        if key is None:
            return fail(422, "validation_failed")
        if not reject_unknown(body, {"day", "ranges", "severity"}) or "day" not in body:
            return fail(422, "validation_failed")
        if "ranges" not in body and "severity" not in body:
            return fail(422, "validation_failed")
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        raw_ranges = body.get("ranges")
        if "ranges" in body:
            if not isinstance(raw_ranges, list) or not (1 <= len(raw_ranges) <= 10):
                return fail(422, "validation_failed")
            for r in raw_ranges:
                if not isinstance(r, dict) or not reject_unknown(r, {"introduced", "fixed"}):
                    return fail(422, "validation_failed")
                if "introduced" not in r or "fixed" not in r:
                    return fail(422, "validation_failed")
                for b in (r["introduced"], r["fixed"]):
                    if b is not None and not isinstance(b, str):
                        return fail(422, "validation_failed")
        if "severity" in body:
            if not is_int(body["severity"]) or not (0 <= body["severity"] <= 100):
                return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(day)
            if stale:
                return stale[0], stale[1], None
            adv = STATE["advisories"].get(adv_id)
            if adv is None:
                return refusal(404, "not_found")
            if adv.get("withdrawn_day") is not None:
                return refusal(409, "withdrawn")
            rev = {"day": day, "seq": 0, "kind": "amend"}
            new_ranges = adv["ranges"]
            new_severity = adv["severity"]
            if "ranges" in body:
                norm_ranges, rerr = normalize_ranges(raw_ranges, adv["ecosystem"])
                if rerr:
                    return rerr[0], rerr[1], None
                new_ranges = norm_ranges
                rev["ranges"] = json_clone(norm_ranges)
            if "severity" in body:
                new_severity = body["severity"]
                rev["severity"] = new_severity
            preview = {**adv, "ranges": new_ranges, "severity": new_severity, "amended_day": day}
            resp = 200, {"advisory": advisory_view(preview)}

            def mutate():
                if "ranges" in body:
                    adv["ranges"] = json_clone(new_ranges)
                if "severity" in body:
                    adv["severity"] = new_severity
                adv["amended_day"] = day
                rev["seq"] = mut_seq.get()
                adv.setdefault("revisions", []).append(rev)
                mut_day.set(day)
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)

    def withdrawal(self, caller, adv_id):
        if caller["kind"] != "feed":
            return fail(403, "forbidden")
        err = self.check_path_ids([adv_id])
        if err:
            return err
        body, err = self.require_body()
        if err:
            return err
        key = self.idempotency_key()
        if key is None:
            return fail(422, "validation_failed")
        if not reject_unknown(body, {"day"}) or "day" not in body:
            return fail(422, "validation_failed")
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(day)
            if stale:
                return stale[0], stale[1], None
            adv = STATE["advisories"].get(adv_id)
            if adv is None:
                return refusal(404, "not_found")
            if adv.get("withdrawn_day") is not None:
                return refusal(409, "withdrawn")
            resp = 200, {"advisory": advisory_view({**adv, "withdrawn_day": day})}

            def mutate():
                adv["withdrawn_day"] = day
                adv.setdefault("revisions", []).append(
                    {"day": day, "seq": mut_seq.get(), "kind": "withdraw"})
                mut_day.set(day)
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)

    def get_advisory(self, caller, adv_id):
        if caller["kind"] != "ops":
            return fail(403, "forbidden")
        err = self.check_path_ids([adv_id])
        if err:
            return err
        adv = STATE["advisories"].get(adv_id)
        if adv is None:
            return fail(404, "not_found")
        return 200, {"advisory": advisory_view(adv)}

    def scan(self, caller, dep_id):
        if caller["kind"] != "scanner":
            return fail(403, "forbidden")
        err = self.check_path_ids([dep_id])
        if err:
            return err
        body, err = self.require_body()
        if err:
            return err
        key = self.idempotency_key()
        if key is None:
            return fail(422, "validation_failed")
        if not reject_unknown(body, {"day", "packages"}) or not {"day", "packages"}.issubset(body.keys()):
            return fail(422, "validation_failed")
        packages = body["packages"]
        if not isinstance(packages, list):
            return fail(422, "validation_failed")
        seen = set()
        norm_packages = []
        for p in packages:
            if not isinstance(p, dict) or not reject_unknown(p, {"ecosystem", "package", "version"}) or not {"package", "version"}.issubset(p.keys()):
                return fail(422, "validation_failed")
            eco = norm_ecosystem(p.get("ecosystem"))
            if eco is None:
                return fail(422, "validation_failed")
            pkg, ver = p["package"], p["version"]
            if not isinstance(pkg, str) or not PKG_RE.match(pkg) or parse_version(ver, eco) is None:
                return fail(422, "validation_failed")
            if (eco, pkg) in seen:
                return fail(422, "validation_failed")
            seen.add((eco, pkg))
            norm_packages.append({"ecosystem": eco, "package": pkg, "version": ver})
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            if day < STATE.get("scan_floor", 0) or day < STATE["highest_day"] - 14:
                return refusal(409, "stale_time")
            dep = STATE["deployments"].get(dep_id)
            if dep is None:
                return refusal(404, "not_found")
            for p in norm_packages:
                if release_text_for(pkg_key(p["ecosystem"], p["package"]), p["version"]) is None:
                    return refusal(409, "unknown_release")
            read_day = max(STATE["highest_day"], day)
            preview = json_clone(dep)
            preview.setdefault("scan_history", []).append(
                {"day": day, "seq": 10 ** 18, "packages": json_clone(norm_packages)})
            preview["packages"] = dep_packages_at(preview, read_day)
            resp = 200, {"deployment": dep_summary(preview, read_day)}

            def mutate():
                dep.setdefault("scan_history", []).append(
                    {"day": day, "seq": mut_seq.get(), "packages": json_clone(norm_packages)})
                read = max(STATE["highest_day"], day)
                dep["packages"] = json_clone(dep_packages_at(dep, read))
                dep["last_scan_day"] = highest_scan_day(dep)
                mut_day.set(day)
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)

    def change(self, caller, dep_id):
        if caller["kind"] != "ops":
            return fail(403, "forbidden")
        err = self.check_path_ids([dep_id])
        if err:
            return err
        body, err = self.require_body()
        if err:
            return err
        key = self.idempotency_key()
        if key is None:
            return fail(422, "validation_failed")
        allowed = {"day", "criticality", "windows"}
        if not reject_unknown(body, allowed) or "day" not in body:
            return fail(422, "validation_failed")
        if "criticality" not in body and "windows" not in body:
            return fail(422, "validation_failed")
        change = {"day": self.parse_day(body)}
        if change["day"] is None:
            return fail(422, "validation_failed")
        if "criticality" in body:
            crit = body["criticality"]
            if not is_int(crit) or not (1 <= crit <= 5):
                return fail(422, "validation_failed")
            change["criticality"] = crit
        if "windows" in body:
            wins = body["windows"]
            if not isinstance(wins, list) or not wins:
                return fail(422, "validation_failed")
            seen = set()
            norm_w = []
            for w in wins:
                if not is_int(w) or not (0 <= w <= 6) or w in seen:
                    return fail(422, "validation_failed")
                seen.add(w)
                norm_w.append(w)
            change["windows"] = norm_w
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(change["day"])
            if stale:
                return stale[0], stale[1], None
            dep = STATE["deployments"].get(dep_id)
            if dep is None:
                return refusal(404, "not_found")
            preview = json_clone(dep)
            preview["changes"] = preview["changes"] + [change]
            resp = 200, {"deployment": dep_summary(preview, change["day"])}

            def mutate():
                change["seq"] = mut_seq.get()
                dep["changes"].append(change)
                mut_day.set(change["day"])
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)

    def parse_as_of(self, query):
        if "as_of" not in query:
            return AS_OF_ABSENT, None
        vals = query["as_of"]
        if len(vals) != 1 or not re.fullmatch(r"[0-9]+", vals[0]):
            return None, fail(422, "validation_failed")
        v = int(vals[0])
        if v < STATE.get("as_of_floor", 0) or v > STATE["highest_day"]:
            return None, fail(422, "validation_failed")
        return v, None

    def parse_known(self, query, as_of):
        if "known" not in query:
            return AS_OF_ABSENT, None
        if as_of is AS_OF_ABSENT:
            return None, fail(422, "validation_failed")
        vals = query["known"]
        if len(vals) != 1 or not re.fullmatch(r"[0-9]+", vals[0]):
            return None, fail(422, "validation_failed")
        v = int(vals[0])
        if v < as_of or v > STATE["highest_day"] or v < STATE.get("known_floor", 0):
            return None, fail(422, "validation_failed")
        return v, None

    def get_deployment(self, caller, dep_id, query):
        err = self.check_path_ids([dep_id])
        if err:
            return err
        if caller["kind"] not in ("team", "ops"):
            return fail(403, "forbidden")
        as_of, err = self.parse_as_of(query)
        if err:
            return err
        dep = STATE["deployments"].get(dep_id)
        if dep is None:
            return fail(404, "not_found")
        if caller["kind"] == "team" and dep["team_id"] != caller["team_id"]:
            return fail(404, "not_found")
        if as_of is AS_OF_ABSENT:
            return 200, {"deployment": dep_summary(dep, STATE["highest_day"])}
        latest = None
        for h in dep.get("scan_history") or []:
            if h["day"] <= as_of:
                if latest is None or (h["day"], h.get("seq", 0)) > (latest["day"], latest.get("seq", 0)):
                    latest = h
        crit, windows = dep_current(dep, as_of)
        return 200, {"deployment": {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": crit,
            "windows": list(windows),
            "packages": json_clone(packages_in_order(latest["packages"])) if latest else [],
            "last_scan_day": latest["day"] if latest else None,
        }}


class Handler(Handler):  # noqa: F811

    def tokens(self, caller):
        if caller["kind"] != "ops":
            return fail(403, "forbidden")
        body, err = self.require_body()
        if err:
            return err
        key = self.idempotency_key()
        if key is None:
            return fail(422, "validation_failed")
        allowed = {"role", "team_id", "token", "day"}
        if not reject_unknown(body, allowed) or "token" not in body or "day" not in body:
            return fail(422, "validation_failed")
        target = None
        has_team = "team_id" in body
        has_role = "role" in body
        if has_team == has_role:
            return fail(422, "validation_failed")
        if has_team:
            team_id = body["team_id"]
            if not isinstance(team_id, str) or not ID_RE.match(team_id):
                return fail(422, "validation_failed")
            target = {"kind": "team", "team_id": team_id}
        else:
            role = body["role"]
            if not isinstance(role, str) or role not in ("feed", "scanner"):
                return fail(422, "validation_failed")
            target = {"kind": role}
        token = body["token"]
        if not isinstance(token, str) or not token:
            return fail(422, "validation_failed")
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(day)
            if stale:
                return stale[0], stale[1], None
            if target["kind"] == "team" and target["team_id"] not in STATE["teams"]:
                return refusal(404, "not_found")
            if token in STATE["token_held"]:
                return refusal(409, "token_taken")
            resp_body = {"token": {"day": day}}
            if target["kind"] == "team":
                resp_body["token"]["team_id"] = target["team_id"]
            else:
                resp_body["token"]["role"] = target["kind"]

            def mutate():
                old_token = None
                for tok, info in STATE["tokens"].items():
                    if info["kind"] == target["kind"] and info.get("team_id") == target.get("team_id"):
                        old_token = tok
                        break
                if old_token is not None:
                    del STATE["tokens"][old_token]
                STATE["tokens"][token] = json_clone(target)
                STATE["token_held"].append(token)
                if target["kind"] == "team" and target["team_id"] in STATE["teams"]:
                    STATE["teams"][target["team_id"]]["token"] = token
                mut_day.set(day)
            return 200, resp_body, mutate
        return process(caller, key, path, body, compute)

    def exposures(self, caller, query):
        if caller["kind"] not in ("team", "ops"):
            return fail(403, "forbidden")
        dep_filter = None
        if "deployment_id" in query:
            vals = query["deployment_id"]
            if len(vals) != 1:
                return fail(422, "validation_failed")
            dep_filter = vals[0]
            if not ID_RE.match(dep_filter):
                return fail(422, "validation_failed")
            dep = STATE["deployments"].get(dep_filter)
            if dep is None:
                return fail(404, "not_found")
            if caller["kind"] == "team" and dep["team_id"] != caller["team_id"]:
                return fail(404, "not_found")
        limit = 100
        if "limit" in query:
            vals = query["limit"]
            if len(vals) != 1 or not re.fullmatch(r"[0-9]+", vals[0]):
                return fail(422, "validation_failed")
            limit = int(vals[0])
            if not (1 <= limit <= 500):
                return fail(422, "validation_failed")
        after = None
        if "after" in query:
            vals = query["after"]
            if len(vals) != 1 or vals[0].count("/") != 1:
                return fail(422, "validation_failed")
            a, b = vals[0].split("/")
            if not ID_RE.match(a) or not ID_RE.match(b):
                return fail(422, "validation_failed")
            after = (a, b)
        eco_filter = None
        if "ecosystem" in query:
            vals = query["ecosystem"]
            if len(vals) != 1 or vals[0] not in ECOSYSTEM_SET:
                return fail(422, "validation_failed")
            eco_filter = vals[0]
        as_of, err = self.parse_as_of(query)
        if err:
            return err
        known, err = self.parse_known(query, as_of)
        if err:
            return err
        day_read = STATE["highest_day"] if as_of is AS_OF_ABSENT else as_of
        cut = None if known is AS_OF_ABSENT else known_cut(known)
        exps = fleet_at(day_read, cut)
        if caller["kind"] == "team":
            exps = [e for e in exps if STATE["deployments"][e["deployment_id"]]["team_id"] == caller["team_id"]]
        if dep_filter is not None:
            exps = [e for e in exps if e["deployment_id"] == dep_filter]
        if eco_filter is not None:
            exps = [e for e in exps if e["ecosystem"] == eco_filter]
        if after is not None:
            exps = [e for e in exps if (e["deployment_id"], e["advisory_id"]) > after]
        has_more = len(exps) > limit
        return 200, {"exposures": json_clone(exps[:limit]), "has_more": has_more}

    def summary(self, caller, query):
        if caller["kind"] != "ops":
            return fail(403, "forbidden")
        as_of, err = self.parse_as_of(query)
        if err:
            return err
        known, err = self.parse_known(query, as_of)
        if err:
            return err
        d = STATE["highest_day"] if as_of is AS_OF_ABSENT else as_of
        cut = None if known is AS_OF_ABSENT else known_cut(known)
        exps = fleet_at(d, cut)
        overdue = sum(1 for e in exps if e["overdue"])
        exploited = sum(1 for e in exps if e["exploited"])
        risk = sum(exposure_weight(e, d, cut) for e in exps)
        return 200, {
            "day": d,
            "open_exposures": len(exps),
            "overdue": overdue,
            "exploited_open": exploited,
            "risk": risk,
        }


class Handler(Handler):  # noqa: F811

    def yanks(self, caller):
        if caller["kind"] != "feed":
            return fail(403, "forbidden")
        body, err = self.require_body()
        if err:
            return err
        key = self.idempotency_key()
        if key is None:
            return fail(422, "validation_failed")
        allowed = {"ecosystem", "package", "version", "day"}
        if not reject_unknown(body, allowed) or not {"package", "version", "day"}.issubset(body.keys()):
            return fail(422, "validation_failed")
        eco = norm_ecosystem(body.get("ecosystem"))
        if eco is None:
            return fail(422, "validation_failed")
        pkg = body["package"]
        if not isinstance(pkg, str) or not PKG_RE.match(pkg):
            return fail(422, "validation_failed")
        if parse_version(body["version"], eco) is None:
            return fail(422, "validation_failed")
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(day)
            if stale:
                return stale[0], stale[1], None
            pk = pkg_key(eco, pkg)
            rel_text = release_text_for(pk, body["version"])
            if rel_text is None:
                return refusal(409, "unknown_release")
            if is_yanked(pk, rel_text):
                return refusal(409, "already_yanked")
            resp = 200, {"yank": {"ecosystem": eco, "package": pkg, "version": rel_text, "day": day}}

            def mutate():
                STATE["yanks"].append({"ecosystem": eco, "package": pkg, "version": rel_text, "day": day})
                mut_day.set(day)
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)

    def freezes(self, caller):
        if caller["kind"] not in ("team", "ops"):
            return fail(403, "forbidden")
        body, err = self.require_body()
        if err:
            return err
        key = self.idempotency_key()
        if key is None:
            return fail(422, "validation_failed")
        allowed = {"deployment_id", "from", "until", "day"}
        if not reject_unknown(body, allowed) or not allowed.issubset(body.keys()):
            return fail(422, "validation_failed")
        dep_id = body["deployment_id"]
        if not isinstance(dep_id, str) or not ID_RE.match(dep_id):
            return fail(422, "validation_failed")
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        frm = body["from"]
        until = body["until"]
        if not is_int(frm) or frm < 0 or not is_int(until) or until < 0:
            return fail(422, "validation_failed")
        if frm < day or until < frm:
            return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(day)
            if stale:
                return stale[0], stale[1], None
            dep = STATE["deployments"].get(dep_id)
            if dep is None:
                return refusal(404, "not_found")
            if caller["kind"] == "team" and dep["team_id"] != caller["team_id"]:
                return refusal(404, "not_found")
            resp = 201, {"freeze": {"deployment_id": dep_id, "from": frm, "until": until, "day": day}}

            def mutate():
                STATE["freezes"].append({"deployment_id": dep_id, "from": frm, "until": until, "day": day})
                mut_day.set(day)
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)

    def acceptances(self, caller):
        if caller["kind"] not in ("team", "ops"):
            return fail(403, "forbidden")
        body, err = self.require_body()
        if err:
            return err
        key = self.idempotency_key()
        if key is None:
            return fail(422, "validation_failed")
        allowed = {"deployment_id", "advisory_id", "until", "day"}
        if not reject_unknown(body, allowed) or not allowed.issubset(body.keys()):
            return fail(422, "validation_failed")
        dep_id = body["deployment_id"]
        adv_id = body["advisory_id"]
        if not isinstance(dep_id, str) or not ID_RE.match(dep_id):
            return fail(422, "validation_failed")
        if not isinstance(adv_id, str) or not ID_RE.match(adv_id):
            return fail(422, "validation_failed")
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        until = body["until"]
        if not is_int(until) or until < day:
            return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(day)
            if stale:
                return stale[0], stale[1], None
            dep = STATE["deployments"].get(dep_id)
            if dep is None:
                return refusal(404, "not_found")
            if caller["kind"] == "team" and dep["team_id"] != caller["team_id"]:
                return refusal(404, "not_found")
            adv = STATE["advisories"].get(adv_id)
            if adv is None or pair_exposure(dep, adv, STATE["highest_day"]) is None:
                return refusal(409, "not_exposed")
            resp = 201, {"acceptance": {"deployment_id": dep_id, "advisory_id": adv_id, "from": day, "until": until}}

            def mutate():
                STATE["acceptances"].append({
                    "deployment_id": dep_id, "advisory_id": adv_id,
                    "from": day, "until": until, "day": day, "seq": mut_seq.get(),
                })
                mut_day.set(day)
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)


class Handler(Handler):  # noqa: F811

    def plans(self, caller):
        if caller["kind"] != "ops":
            return fail(403, "forbidden")
        body, err = self.require_body()
        if err:
            return err
        key = self.idempotency_key()
        if key is None:
            return fail(422, "validation_failed")
        if not reject_unknown(body, {"day", "slots"}) or not {"day", "slots"}.issubset(body.keys()):
            return fail(422, "validation_failed")
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        slots = body["slots"]
        if not is_int(slots) or not (0 <= slots <= 1000):
            return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(day)
            if stale:
                return stale[0], stale[1], None
            if str(day) in STATE["plans"]:
                return refusal(409, "already_planned")
            exps = sorted(
                open_exposures(),
                key=lambda e: (-exposure_weight(e, day), e["deployment_id"], e["advisory_id"]),
            )
            exps = [
                e for e in exps
                if not is_frozen(e["deployment_id"], day)
                and day % 7 in dep_current(STATE["deployments"][e["deployment_id"]], day)[1]
                and not is_accepted(e["deployment_id"], e["advisory_id"], day)
            ]
            plan = []

            def walk_once():
                added = False
                for e in exps:
                    dep_id = e["deployment_id"]
                    adv = STATE["advisories"][e["advisory_id"]]
                    eco = adv["ecosystem"]
                    pk = pkg_key(eco, adv["package"])
                    ups_dep = [u for u in plan if u["deployment_id"] == dep_id]
                    planned_pks = set(pkg_key(u["ecosystem"], u["package"]) for u in ups_dep)
                    if pk in planned_pks:
                        continue
                    dep = STATE["deployments"][dep_id]
                    cur = dep_version_map(dep)
                    if pk not in cur:
                        continue
                    cpv = parse_version(cur[pk], eco)
                    for pv, vtext in version_list(pk):
                        if cpv is None or cmp_version(eco, pv, cpv) <= 0:
                            continue
                        if is_yanked(pk, vtext):
                            continue
                        if any(version_in_range(eco, pv, r) for r in adv["ranges"]):
                            continue
                        cand = plan + [{"deployment_id": dep_id, "ecosystem": eco, "package": adv["package"], "version": vtext}]
                        if rule3_ok(cand, day, slots):
                            plan.append(cand[-1])
                            added = True
                            break
                return added

            while True:
                while walk_once():
                    pass
                chosen = None
                for e in exps:
                    ups_dep = [u for u in plan if u["deployment_id"] == e["deployment_id"]]
                    if upgrade_closes(e, ups_dep):
                        continue
                    chosen = find_closing_set(e, plan, day, slots)
                    if chosen:
                        break
                if not chosen:
                    break
                plan.extend(chosen)
            result = {"day": day, "slots": slots, "upgrades": plan}
            resp = 201, {"plan": json_clone(result)}

            def mutate():
                STATE["plans"][str(day)] = json_clone(result)
                mut_day.set(day)
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)


DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Exposure dashboard</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 1.5rem; color: #1b1b1b; }
  label, button, select, input { font-size: 1rem; }
  .row { margin: .5rem 0; display: flex; gap: .5rem; align-items: center; flex-wrap: wrap; }
  #summary { display: flex; gap: 1.25rem; flex-wrap: wrap; margin: 1rem 0; }
  #summary div { background: #f2f4f8; padding: .5rem .75rem; border-radius: .4rem; }
  #summary span[data-testid] { font-weight: 600; }
  [data-testid="dashboard-error"] { color: #b00020; font-weight: 600; margin: .75rem 0; }
  [data-testid="exposures"] { display: grid; gap: .35rem; margin-top: 1rem; }
  [data-testid^="exposure-"] { display: flex; gap: 1rem; padding: .35rem .5rem; background: #fafafa; border: 1px solid #e4e4e4; border-radius: .3rem; }
  [data-testid^="exposure-"] span { min-width: 6rem; }
</style>
</head>
<body>
<h1>Exposure dashboard</h1>
<div class="row">
  <label>Ops token <input data-testid="dashboard-token" type="text" autocomplete="off"></label>
  <button data-testid="dashboard-open" type="button">Open</button>
  <button data-testid="dashboard-refresh" type="button">Refresh</button>
</div>
<div class="row">
  <label>Ecosystem
    <select data-testid="exposures-ecosystem">
      <option value="">all</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </label>
</div>
<div data-testid="dashboard-error" style="display:none"></div>
<div id="summary"></div>
<div data-testid="exposures"></div>
<script>
(function () {
  var tokenInput = document.querySelector('[data-testid="dashboard-token"]');
  var openBtn = document.querySelector('[data-testid="dashboard-open"]');
  var refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
  var ecoSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
  var errEl = document.querySelector('[data-testid="dashboard-error"]');
  var summaryEl = document.getElementById('summary');
  var expEl = document.querySelector('[data-testid="exposures"]');
  var opened = false;

  function clearFleet() {
    summaryEl.innerHTML = '';
    expEl.innerHTML = '';
  }
  function showError(msg) {
    errEl.textContent = msg;
    errEl.style.display = 'block';
    clearFleet();
    opened = false;
  }
  function hideError() {
    errEl.textContent = '';
    errEl.style.display = 'none';
  }
  function summaryField(name, value) {
    var wrap = document.createElement('div');
    var label = document.createElement('span');
    label.textContent = name + ': ';
    var val = document.createElement('span');
    val.setAttribute('data-testid', 'summary-' + name);
    val.textContent = String(value);
    wrap.appendChild(label);
    wrap.appendChild(val);
    summaryEl.appendChild(wrap);
  }
  function renderSummary(s) {
    summaryEl.innerHTML = '';
    summaryField('day', s.day);
    summaryField('open-exposures', s.open_exposures);
    summaryField('overdue', s.overdue);
    summaryField('exploited-open', s.exploited_open);
    summaryField('risk', s.risk);
  }
  function renderExposures(list) {
    expEl.innerHTML = '';
    list.forEach(function (x) {
      var id = x.deployment_id + '/' + x.advisory_id;
      var row = document.createElement('div');
      row.setAttribute('data-testid', 'exposure-' + id);
      function child(suffix, text) {
        var el = document.createElement('span');
        el.setAttribute('data-testid', 'exposure-' + id + '-' + suffix);
        el.textContent = text;
        row.appendChild(el);
      }
      child('package', x.ecosystem + ' ' + x.package);
      child('version', x.version);
      child('due', String(x.fix_by));
      child('state', x.exploited ? 'exploited' : (x.overdue ? 'overdue' : 'open'));
      expEl.appendChild(row);
    });
  }
  function load() {
    var token = tokenInput.value;
    var headers = { 'Authorization': 'Bearer ' + token };
    fetch('/summary', { headers: headers }).then(function (r) {
      if (!r.ok) { showError('Token rejected (' + r.status + ')'); return null; }
      return r.json();
    }).then(function (summary) {
      if (!summary) { return null; }
      var q = '/exposures?limit=50';
      if (ecoSelect.value) { q += '&ecosystem=' + encodeURIComponent(ecoSelect.value); }
      return fetch(q, { headers: headers }).then(function (r) {
        if (!r.ok) { showError('Could not read exposures (' + r.status + ')'); return null; }
        return r.json();
      }).then(function (data) {
        if (!data) { return; }
        hideError();
        renderSummary(summary);
        renderExposures(data.exposures);
        opened = true;
      });
    }).catch(function (e) {
      showError('Request failed: ' + e);
    });
  }
  openBtn.addEventListener('click', load);
  refreshBtn.addEventListener('click', load);
  ecoSelect.addEventListener('change', function () { if (opened) { load(); } });
})();
</script>
</body>
</html>
"""


class Server(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


def main():
    load_state()
    port = int(os.environ.get("PORT", "8080"))
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
