import json
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
TOKENS_FILE = BASE_DIR / "tokens.json"
CONFIG_FILE = BASE_DIR / "config.json"

def load_tokens():
    if not TOKENS_FILE.exists():
        return {}
    try:
        with open(TOKENS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}

def save_tokens(data):
    with open(TOKENS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)

def load_config():
    env_user = os.environ.get("ADMIN_USER")
    env_pass = os.environ.get("ADMIN_PASS")
    if env_user and env_pass:
        return {"admin_user": env_user, "admin_pass": env_pass}

    if not CONFIG_FILE.exists():
        default_config = {
            "admin_user": "admin",
            "admin_pass": "admin123"
        }
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(default_config, f, indent=4)
        return default_config
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {"admin_user": "admin", "admin_pass": "admin"}


def save_config(data: dict):
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)


def _ensure_config_structure(cfg: dict):
    # Ensure older configs get sensible defaults
    if "users" not in cfg:
        cfg["users"] = {}
    if "sessions" not in cfg:
        cfg["sessions"] = {}
    return cfg


def _hash_password(password: str, salt: bytes):
    import hashlib
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000).hex()


def add_user(username: str, password: str):
    cfg = load_config()
    cfg = _ensure_config_structure(cfg)
    if username in cfg["users"]:
        return False
    import os
    salt = os.urandom(16)
    pwd_hash = _hash_password(password, salt)
    cfg["users"][username] = {"salt": salt.hex(), "hash": pwd_hash}
    save_config(cfg)
    return True


def verify_user(username: str, password: str):
    cfg = load_config()
    cfg = _ensure_config_structure(cfg)
    user = cfg["users"].get(username)
    if not user:
        return False
    salt = bytes.fromhex(user["salt"])
    return user["hash"] == _hash_password(password, salt)


def create_session(token: str, username: str, role: str = "user"):
    cfg = load_config()
    cfg = _ensure_config_structure(cfg)
    cfg["sessions"][token] = {"username": username, "role": role}
    save_config(cfg)


def get_session(token: str):
    cfg = load_config()
    cfg = _ensure_config_structure(cfg)
    return cfg["sessions"].get(token)
