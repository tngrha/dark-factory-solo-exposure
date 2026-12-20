from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from copy import deepcopy
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DATA_DIR = os.environ.get("DATA_DIR", "/data")
STATE_PATH = os.path.join(DATA_DIR, "state.json")
LOCK = threading.RLock()

ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
PKG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
VER_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")


def now_state():
    return {
        "version": 1,
        "highest_day": 0,
        "teams": {},  # team_id -> {team_id, token}
        "deployments": {},  # dep_id -> {deployment_id, team_id, criticality, windows, packages:[{package,version}], last_scan_day, changes:[{day,criticality?,windows?}]}
        "tokens": {  # token -> {kind:'feed'|'scanner'|'ops'|'team', team_id?}
        },
        "token_held": [],  # list of tokens ever held
        "releases": {},  # package -> {version: day}
        "advisories": {},  # advisory_id -> advisory
        "plans": {},  # day(str) -> plan
        "idempotency": {},  # caller -> {key: {method,path,body_hash,status,body}}
        "exposure_instances": [],  # {deployment_id,advisory_id,package,version,opened_day,closed_day,fix_by}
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


def parse_version(s):
    if not isinstance(s, str) or not VER_RE.match(s):
        return None
    a, b, c = s.split(".")
    return (int(a), int(b), int(c))


def version_str(t):
    return f"{t[0]}.{t[1]}.{t[2]}"


def cmp_version(a, b):
    return (a > b) - (a < b)


def version_in_range(v, r):
    intro = r["introduced"]
    fixed = r["fixed"]
    if isinstance(v, str):
        v = parse_version(v)
    if intro is not None and isinstance(intro, str):
        intro = parse_version(intro)
    if fixed is not None and isinstance(fixed, str):
        fixed = parse_version(fixed)
    if intro is not None and cmp_version(v, intro) < 0:
        return False
    if fixed is not None and cmp_version(v, fixed) >= 0:
        return False
    return True


def validate_version_field(s):
    t = parse_version(s)
    if t is None:
        return None
    return t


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
    status, payload, mutate = compute()
    recs[key] = {
        "path": path,
        "body_hash": json.dumps(fp, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
        "status": status,
        "body": json_clone(payload),
    }
    if mutate is not None:
        mutate()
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


def check_stale(day):
    if day < STATE["highest_day"]:
        return fail(409, "stale_time")
    return None


def dep_current(dep, day):
    crit = dep["criticality"]
    windows = dep["windows"]
    for ch in dep["changes"]:
        if ch["day"] <= day:
            if "criticality" in ch:
                crit = ch["criticality"]
            if "windows" in ch:
                windows = ch["windows"]
    return crit, windows


def exposure_key(dep_id, adv_id):
    return (dep_id, adv_id)


def dep_exposed_version(dep, advisory):
    if not advisory.get("ranges"):
        return None
    for p in dep["packages"]:
        pv = parse_version(p["version"])
        if p["package"] == advisory["package"] and any(version_in_range(pv, r) for r in advisory["ranges"]):
            return p["version"]
    return None


def open_exposure_instances(day=None):
    out = {}
    for dep_id, dep in STATE["deployments"].items():
        for adv_id, adv in STATE["advisories"].items():
            v = dep_exposed_version(dep, adv)
            if v is not None:
                # determine which instance this belongs to by finding the latest open with same package/version
                out[exposure_key(dep_id, adv_id)] = {
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "package": adv["package"],
                    "version": v,
                }
    return out


def severity_fix_by(opened_day, severity):
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def reconcile_exposures(trigger_day):
    current = open_exposure_instances()
    insts = STATE["exposure_instances"]
    open_map = {}
    for inst in insts:
        if inst.get("closed_day") is None:
            open_map[exposure_key(inst["deployment_id"], inst["advisory_id"])] = inst
    # close ones no longer held; keep continuing ones and track the running version
    for k, inst in list(open_map.items()):
        if k not in current:
            inst["closed_day"] = trigger_day
        else:
            inst["version"] = current[k]["version"]
    # open new ones
    for k, cur in current.items():
        if k not in open_map:
            adv = STATE["advisories"][k[1]]
            insts.append({
                "deployment_id": k[0],
                "advisory_id": k[1],
                "package": cur["package"],
                "version": cur["version"],
                "opened_day": trigger_day,
                "closed_day": None,
                "fix_by": severity_fix_by(trigger_day, adv["severity"]),
            })


def open_exposures(day=None):
    result = []
    for inst in STATE["exposure_instances"]:
        if inst["closed_day"] is not None:
            continue
        adv = STATE["advisories"][inst["advisory_id"]]
        exploited = adv.get("exploited_day") is not None
        overdue = STATE["highest_day"] > inst["fix_by"]
        result.append({
            "deployment_id": inst["deployment_id"],
            "advisory_id": inst["advisory_id"],
            "package": inst["package"],
            "version": inst["version"],
            "opened_day": inst["opened_day"],
            "fix_by": inst["fix_by"],
            "exploited": exploited,
            "overdue": overdue,
        })
    result.sort(key=lambda x: (x["deployment_id"], x["advisory_id"]))
    return result


def exposure_weight(exp, day):
    dep = STATE["deployments"][exp["deployment_id"]]
    adv = STATE["advisories"][exp["advisory_id"]]
    crit, _ = dep_current(dep, day)
    exploited_mult = 10 if adv.get("exploited_day") is not None and adv["exploited_day"] <= day else 1
    overdue_mult = 5 if day > exp["fix_by"] else 1
    return crit * adv["severity"] * exploited_mult * overdue_mult


def dep_summary(dep, day):
    crit, windows = dep_current(dep, day)
    return {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": crit,
        "windows": list(windows),
        "packages": sorted(json_clone(dep["packages"]), key=lambda p: p["package"]),
        "last_scan_day": dep["last_scan_day"],
    }


def advisory_view(adv):
    return {
        "advisory_id": adv["advisory_id"],
        "package": adv["package"],
        "ranges": json_clone(adv["ranges"]),
        "severity": adv["severity"],
        "likelihood": adv["likelihood"],
        "published_day": adv["published_day"],
        "exploited_day": adv.get("exploited_day"),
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
            return self.get_deployment(caller, m.group(1))
        m = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
        if m and method == "POST":
            return self.exploited(caller, m.group(1))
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
        if method == "GET" and path == "/summary":
            return self.summary(caller)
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
            if body is None or not self.valid_export(body):
                return fail(422, "validation_failed")
            STATE = json_clone(body)
            save_state()
            return 204, None
        return fail(404, "not_found")

    def valid_export(self, doc):
        required = {
            "version", "highest_day", "teams", "deployments", "tokens", "token_held",
            "releases", "advisories", "plans", "idempotency", "exposure_instances",
        }
        if not isinstance(doc, dict) or not required.issubset(doc.keys()):
            return False
        if doc.get("version") != 1:
            return False
        if not is_int(doc["highest_day"]) or doc["highest_day"] < 0:
            return False
        for k in ["teams", "deployments", "tokens", "token_held", "releases", "advisories", "plans", "idempotency", "exposure_instances"]:
            if not isinstance(doc[k], dict if k in ("teams", "deployments", "tokens", "releases", "advisories", "plans", "idempotency") else list):
                return False
        return True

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
        if not reject_unknown(body, {"package", "version", "day"}):
            return fail(422, "validation_failed")
        if not all(k in body for k in ["package", "version", "day"]):
            return fail(422, "validation_failed")
        pkg = body["package"]
        if not isinstance(pkg, str) or not PKG_RE.match(pkg):
            return fail(422, "validation_failed")
        if parse_version(body["version"]) is None:
            return fail(422, "validation_failed")
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(day)
            if stale:
                return stale[0], stale[1], None
            vers = STATE["releases"].setdefault(pkg, {})
            if body["version"] in vers:
                return refusal(409, "already_released")
            resp = 201, {"release": {"package": pkg, "version": body["version"], "day": day}}

            def mutate():
                vers[body["version"]] = day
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
        allowed = {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}
        if not reject_unknown(body, allowed) or not allowed.issubset(body.keys()):
            return fail(422, "validation_failed")
        adv_id = body["advisory_id"]
        if not isinstance(adv_id, str) or not ID_RE.match(adv_id):
            return fail(422, "validation_failed")
        pkg = body["package"]
        if not isinstance(pkg, str) or not PKG_RE.match(pkg):
            return fail(422, "validation_failed")
        ranges = body["ranges"]
        if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
            return fail(422, "validation_failed")
        norm_ranges = []
        for r in ranges:
            if not isinstance(r, dict) or not reject_unknown(r, {"introduced", "fixed"}):
                return fail(422, "validation_failed")
            if "introduced" not in r or "fixed" not in r:
                return fail(422, "validation_failed")
            intro = r["introduced"]
            fixed = r["fixed"]
            it = None if intro is None else parse_version(intro)
            ft = None if fixed is None else parse_version(fixed)
            if intro is not None and it is None:
                return fail(422, "validation_failed")
            if fixed is not None and ft is None:
                return fail(422, "validation_failed")
            if it is not None and ft is not None and cmp_version(it, ft) >= 0:
                return fail(422, "validation_failed")
            norm_ranges.append({"introduced": version_str(it) if it else None, "fixed": version_str(ft) if ft else None})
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
                "package": pkg,
                "ranges": json_clone(norm_ranges),
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
            }
            resp = 201, {"advisory": advisory_view(adv)}

            def mutate():
                STATE["advisories"][adv_id] = adv
                mut_day.set(day)
                reconcile_exposures(day)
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
            if adv.get("exploited_day") is not None:
                return refusal(409, "already_exploited")
            resp = 200, {"advisory": advisory_view({**adv, "exploited_day": day})}

            def mutate():
                adv["exploited_day"] = day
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
            if not isinstance(p, dict) or not reject_unknown(p, {"package", "version"}) or not {"package", "version"}.issubset(p.keys()):
                return fail(422, "validation_failed")
            pkg, ver = p["package"], p["version"]
            if not isinstance(pkg, str) or not PKG_RE.match(pkg) or parse_version(ver) is None:
                return fail(422, "validation_failed")
            if pkg in seen:
                return fail(422, "validation_failed")
            seen.add(pkg)
            norm_packages.append({"package": pkg, "version": ver})
        day = self.parse_day(body)
        if day is None:
            return fail(422, "validation_failed")
        path = self.path.split("?")[0].rstrip("/") or "/"

        def compute():
            stale = check_stale(day)
            if stale:
                return stale[0], stale[1], None
            dep = STATE["deployments"].get(dep_id)
            if dep is None:
                return refusal(404, "not_found")
            for p in norm_packages:
                if p["version"] not in STATE["releases"].get(p["package"], {}):
                    return refusal(409, "unknown_release")
            resp = 200, {"deployment": dep_summary({**dep, "packages": json_clone(norm_packages), "last_scan_day": day}, day)}

            def mutate():
                dep["packages"] = json_clone(norm_packages)
                dep["last_scan_day"] = day
                mut_day.set(day)
                reconcile_exposures(day)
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
                dep["changes"].append(change)
                mut_day.set(change["day"])
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)

    def get_deployment(self, caller, dep_id):
        err = self.check_path_ids([dep_id])
        if err:
            return err
        if caller["kind"] not in ("team", "ops"):
            return fail(403, "forbidden")
        dep = STATE["deployments"].get(dep_id)
        if dep is None:
            return fail(404, "not_found")
        if caller["kind"] == "team" and dep["team_id"] != caller["team_id"]:
            return fail(404, "not_found")
        return 200, {"deployment": dep_summary(dep, STATE["highest_day"])}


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
        exps = open_exposures()
        if caller["kind"] == "team":
            exps = [e for e in exps if STATE["deployments"][e["deployment_id"]]["team_id"] == caller["team_id"]]
        if dep_filter is not None:
            exps = [e for e in exps if e["deployment_id"] == dep_filter]
        if after is not None:
            exps = [e for e in exps if (e["deployment_id"], e["advisory_id"]) > after]
        has_more = len(exps) > limit
        return 200, {"exposures": json_clone(exps[:limit]), "has_more": has_more}

    def summary(self, caller):
        if caller["kind"] != "ops":
            return fail(403, "forbidden")
        d = STATE["highest_day"]
        exps = open_exposures()
        overdue = sum(1 for e in exps if d > e["fix_by"])
        exploited = sum(1 for e in exps if e["exploited"])
        risk = sum(exposure_weight(e, d) for e in exps)
        return 200, {
            "day": d,
            "open_exposures": len(exps),
            "overdue": overdue,
            "exploited_open": exploited,
            "risk": risk,
        }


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
            exps = open_exposures()
            candidates = []
            for e in exps:
                dep = STATE["deployments"][e["deployment_id"]]
                crit, windows = dep_current(dep, day)
                if day % 7 not in windows:
                    continue
                adv = STATE["advisories"][e["advisory_id"]]
                current = parse_version(e["version"])
                best = None
                for ver_s, vday in STATE["releases"].get(adv["package"], {}).items():
                    vt = parse_version(ver_s)
                    if cmp_version(vt, current) > 0 and all(not version_in_range(vt, r) for r in adv["ranges"]):
                        if best is None or cmp_version(vt, best) < 0:
                            best = vt
                if best is None:
                    continue
                candidates.append((-exposure_weight(e, day), e["deployment_id"], e["advisory_id"], adv["package"], version_str(best)))
            candidates.sort()
            chosen = []
            seen_pairs = set()
            for negw, dep_id, adv_id, pkg, ver in candidates:
                if len(chosen) >= slots:
                    break
                pair = (dep_id, pkg)
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                chosen.append({"deployment_id": dep_id, "package": pkg, "version": ver})
            plan = {"day": day, "slots": slots, "upgrades": chosen}
            resp = 201, {"plan": json_clone(plan)}

            def mutate():
                STATE["plans"][str(day)] = json_clone(plan)
                mut_day.set(day)
            return resp[0], resp[1], mutate
        return process(caller, key, path, body, compute)


class Server(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


def main():
    load_state()
    port = int(os.environ.get("PORT", "8080"))
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
