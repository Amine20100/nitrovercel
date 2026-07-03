import json
import os
import re
import secrets
import shutil
import time
import urllib.parse
from pathlib import Path

import requests
from flask import Flask, jsonify, request, send_file, send_from_directory


APP_ROOT = Path(__file__).resolve().parents[1]
SYSTEM_DIR = APP_ROOT / "@khatri_ashok04_system"
MINIAPP_DIR = SYSTEM_DIR / "miniapp"
SEED_DATA_DIR = SYSTEM_DIR / "data"
DATA_DIR = Path(os.environ.get("NITRO_DATA_DIR", "/tmp/nitro_vercel_data"))

DEFAULT_MODS = {
    "9999": {"name": "Drag Only", "status": "safe", "updated_at": 0, "updated_by": None},
    "9998": {"name": "Antenna Hand", "status": "safe", "updated_at": 0, "updated_by": None},
    "9997": {"name": "Magic Bullet", "status": "not_safe", "updated_at": 0, "updated_by": None},
    "9996": {"name": "Body 90%", "status": "safe", "updated_at": 0, "updated_by": None},
    "9995": {"name": "Drag + Antenna", "status": "safe", "updated_at": 0, "updated_by": None},
}

app = Flask(__name__)


def ensure_data_dir():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for name, default in (
        ("allowed_ips.json", {}),
        ("license_keys.json", {}),
        ("database.json", {"admins": {}, "keys": {}, "users": {}}),
        ("freeze_state.json", {"frozen": False}),
        ("mod_safety_status.json", DEFAULT_MODS),
    ):
        target = DATA_DIR / name
        if target.exists():
            continue
        seed = SEED_DATA_DIR / name
        if seed.exists():
            shutil.copyfile(seed, target)
        else:
            save_json(name, default)


def load_json(name, default):
    ensure_data_dir()
    path = DATA_DIR / name
    try:
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(name, data):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / name
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def require_api_secret():
    secret = os.environ.get("API_SECRET", "").strip()
    if not secret:
        return None
    supplied = request.headers.get("x-api-key") or request.args.get("api_key") or ""
    if secrets.compare_digest(secret, supplied):
        return None
    return jsonify({"ok": False, "error": "unauthorized"}), 401


def normalize_key(value):
    return "".join(str(value or "").split()).upper()


def parse_ipv4(value):
    match = re.match(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$", str(value or "").strip())
    if not match:
        return None
    parts = [int(x) for x in match.groups()]
    if any(part < 0 or part > 255 for part in parts):
        return None
    return ".".join(str(part) for part in parts)


def random_segment(length=4):
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def generate_license_key():
    return f"{random_segment()}-{random_segment()}-{random_segment()}"


def is_frozen():
    return bool(load_json("freeze_state.json", {"frozen": False}).get("frozen", False))


def create_pending_key(admin_id, duration_type, days, cost):
    keys = load_json("license_keys.json", {})
    key = generate_license_key()
    while key in keys:
        key = generate_license_key()
    keys[key] = {
        "status": "pending",
        "admin": str(admin_id),
        "duration_days": int(days),
        "duration_type": str(duration_type),
        "created_at": time.time(),
        "cost_paid": float(cost),
    }
    save_json("license_keys.json", keys)
    return key


def bind_ip_to_key(key, rec, public_ip, expires_at):
    ips = load_json("allowed_ips.json", {})
    old_ip = rec.get("activated_ip")
    admin = rec.get("admin")
    existing = ips.get(public_ip)
    if existing and existing.get("license_key") != key and float(existing.get("expires_at", 0) or 0) > time.time():
        return False, "ip_in_use"

    for ip, data in list(ips.items()):
        if data.get("license_key") == key and ip != public_ip:
            ips.pop(ip, None)
    if old_ip and old_ip != public_ip and ips.get(old_ip, {}).get("license_key") == key:
        ips.pop(old_ip, None)

    ips[public_ip] = {"expires_at": expires_at, "admin": admin, "license_key": key}
    save_json("allowed_ips.json", ips)

    db = load_json("database.json", {"admins": {}, "keys": {}, "users": {}})
    db.setdefault("keys", {})[public_ip] = {
        "admin": admin,
        "created": db.get("keys", {}).get(public_ip, {}).get("created", time.time()),
        "license_key": key,
    }
    save_json("database.json", db)
    return True, None


def bind_key_by_device(key_raw, public_ip, device_token, user_id=None):
    key = normalize_key(key_raw)
    if len(key.replace("-", "")) != 12 or key.count("-") != 2:
        return False, "bad_format"
    if not device_token:
        return False, "missing_device_token"
    if is_frozen():
        return False, "frozen"

    keys = load_json("license_keys.json", {})
    rec = keys.get(key)
    if not rec:
        return False, "not_found"
    if rec.get("banned"):
        return False, "banned"

    now = time.time()
    if rec.get("status") == "pending":
        expires_at = now + int(rec.get("duration_days", 1)) * 86400
        ok, err = bind_ip_to_key(key, rec, public_ip, expires_at)
        if not ok:
            return False, err
        rec.update({
            "status": "active",
            "activated_ip": public_ip,
            "activated_at": now,
            "expires_at": expires_at,
            "device_token": str(device_token),
            "device_bound_at": now,
        })
        if user_id:
            rec["api_user"] = str(user_id)
        keys[key] = rec
        save_json("license_keys.json", keys)
        return True, None

    if rec.get("status") == "active":
        expires_at = float(rec.get("expires_at", 0) or 0)
        if expires_at <= now:
            return False, "expired"
        bound = str(rec.get("device_token", "") or "")
        incoming = str(device_token)
        if bound and bound != incoming:
            return False, "device_mismatch"
        if not bound:
            rec["device_token"] = incoming
            rec["device_bound_at"] = now
        ok, err = bind_ip_to_key(key, rec, public_ip, expires_at)
        if not ok:
            return False, err
        rec["activated_ip"] = public_ip
        rec["last_rebind_at"] = now
        rec["rebind_count"] = int(rec.get("rebind_count", 0)) + 1
        keys[key] = rec
        save_json("license_keys.json", keys)
        return True, None

    return False, "already_used"


def detect_public_host():
    explicit = os.environ.get("PROXY_PUBLIC_HOST", "").strip()
    if explicit:
        return explicit, "env"
    for key in ("VERCEL_PROJECT_PRODUCTION_URL", "VERCEL_URL"):
        value = os.environ.get(key, "").strip()
        if value:
            return value.removeprefix("https://").removeprefix("http://"), key.lower()
    host = (request.headers.get("x-forwarded-host") or request.host or "").split(",")[0].strip()
    if host:
        return host.split(":")[0].strip("[]"), "request"
    try:
        data = requests.get("https://api.ipify.org?format=json", timeout=5).json()
        return str(data.get("ip", "")).strip(), "ip_api"
    except Exception:
        return "", "unknown"


@app.get("/")
def root():
    return send_from_directory(MINIAPP_DIR, "index.html")


@app.get("/miniapp")
def miniapp_index():
    return send_from_directory(MINIAPP_DIR, "index.html")


@app.get("/miniapp/tutorial")
def miniapp_tutorial():
    return send_from_directory(MINIAPP_DIR, "tutorial.html")


@app.get("/miniapp/files/<path:filename>")
def miniapp_files(filename):
    if filename == "NitroXMitm.pem":
        filename = "MrwXMitm.pem"
    files_dir = MINIAPP_DIR / "files"
    full_path = files_dir / filename
    if not full_path.is_file():
        return "File not found", 404
    lower = filename.lower()
    if lower.endswith((".mp4", ".webm", ".mov")):
        return send_file(full_path, as_attachment=False, conditional=True)
    download_name = "NitroXMitm.crt" if lower.endswith(".pem") else Path(filename).name
    return send_file(full_path, as_attachment=True, download_name=download_name)


@app.get("/miniapp/mod_safety")
def miniapp_mod_safety():
    return jsonify({"ok": True, "mods": load_json("mod_safety_status.json", DEFAULT_MODS)})


@app.get("/miniapp/proxy_settings")
def proxy_settings():
    host, source = detect_public_host()
    return jsonify({"ok": True, "host": host, "source": source, "ports": [9999, 9998, 9997, 9996, 9995]})


@app.post("/miniapp/activate")
@app.post("/api/activate")
def activate():
    payload = request.get_json(force=True, silent=True) or {}
    key_raw = str(payload.get("key", "")).strip()
    ip = parse_ipv4(payload.get("ip")) or parse_ipv4(request.headers.get("x-forwarded-for", "").split(",")[0])
    device_token = str(payload.get("device_token", "")).strip()
    user_id = str(payload.get("user_id") or "").strip()
    if not key_raw or not ip:
        return jsonify({"ok": False, "error": "missing_fields"}), 400
    ok, err = bind_key_by_device(key_raw, ip, device_token, user_id or None)
    if not ok:
        return jsonify({"ok": False, "error": err}), 403
    key = normalize_key(key_raw)
    rec = load_json("license_keys.json", {}).get(key, {})
    return jsonify({"ok": True, "key": key, "ip": rec.get("activated_ip", ip), "expires_at": rec.get("expires_at", 0)})


@app.post("/miniapp/status")
@app.post("/api/status")
def status():
    payload = request.get_json(force=True, silent=True) or {}
    device_token = str(payload.get("device_token", "")).strip()
    ip = parse_ipv4(payload.get("ip"))
    if not device_token:
        return jsonify({"ok": False, "error": "missing_device_token"}), 400
    now = time.time()
    active = []
    for key, rec in load_json("license_keys.json", {}).items():
        if rec.get("status") != "active":
            continue
        if float(rec.get("expires_at", 0) or 0) <= now:
            continue
        if str(rec.get("device_token", "")).strip() != device_token:
            continue
        if ip and rec.get("activated_ip") != ip:
            bind_key_by_device(key, ip, device_token)
            rec = load_json("license_keys.json", {}).get(key, rec)
        active.append({
            "key": key,
            "ip": rec.get("activated_ip"),
            "expires_at": rec.get("expires_at", 0),
            "duration_days": rec.get("duration_days", 0),
        })
    return jsonify({"ok": True, "active": active, "frozen": is_frozen()})


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "runtime": "vercel", "time": time.time()})


@app.post("/api/keys")
def api_create_keys():
    auth_error = require_api_secret()
    if auth_error:
        return auth_error
    payload = request.get_json(force=True, silent=True) or {}
    count = max(1, min(int(payload.get("count", 1)), 200))
    days = max(1, int(payload.get("days", 1)))
    admin_id = str(payload.get("admin_id") or os.environ.get("OWNER_ID") or "api")
    keys = [create_pending_key(admin_id, "api", days, 0.0) for _ in range(count)]
    return jsonify({"ok": True, "keys": keys, "days": days})


@app.get("/api/keys")
def api_list_keys():
    auth_error = require_api_secret()
    if auth_error:
        return auth_error
    return jsonify({"ok": True, "keys": load_json("license_keys.json", {})})


@app.post("/api/mod_safety/<port>")
def api_update_mod_safety(port):
    auth_error = require_api_secret()
    if auth_error:
        return auth_error
    payload = request.get_json(force=True, silent=True) or {}
    status_value = str(payload.get("status", "")).strip()
    if status_value not in ("safe", "not_safe"):
        return jsonify({"ok": False, "error": "bad_status"}), 400
    mods = load_json("mod_safety_status.json", DEFAULT_MODS)
    if str(port) not in mods:
        return jsonify({"ok": False, "error": "not_found"}), 404
    mods[str(port)]["status"] = status_value
    mods[str(port)]["updated_at"] = time.time()
    mods[str(port)]["updated_by"] = payload.get("updated_by", "api")
    save_json("mod_safety_status.json", mods)
    return jsonify({"ok": True, "mod": mods[str(port)]})


@app.post("/api/freeze")
def api_freeze():
    auth_error = require_api_secret()
    if auth_error:
        return auth_error
    payload = request.get_json(force=True, silent=True) or {}
    frozen = bool(payload.get("frozen", False))
    save_json("freeze_state.json", {"frozen": frozen, "updated_at": time.time()})
    return jsonify({"ok": True, "frozen": frozen})


# Vercel Python runtime looks for the WSGI app object.
handler = app
