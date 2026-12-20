# -*- coding: utf-8 -*-
"""
JXE Guest Account Generator (Synced with main (1).py crypto, device consistency & pacing)
Includes full compatibility exports for app.py:
AccountGenerator, build_login_and_data_payloads, REGIONAL_IPS, canonical_region, registration_lang
"""

import base64
import hashlib
import hmac
import json
import os
import random
import socket
import string
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests
import urllib3
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
try:
    import urllib3.util.connection as _u3_conn
    _u3_conn.allowed_gai_family = lambda: socket.AF_INET
except Exception:
    pass

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
ACCOUNTS_FILE = os.path.join(CURRENT_DIR, "accounts.json")
DEVICES_FILE = os.path.join(CURRENT_DIR, "devices.json")


class Config:
    ACCOUNTS_FILE = ACCOUNTS_FILE
    API_HEX_KEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
    API_SECRET_KEY = API_HEX_KEY
    CLIENT_SECRET = API_HEX_KEY

    AES_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
    AES_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

    APP_ID = 100067
    RELEASE_VER = "OB55"
    GAME_VERSION = "1.132.21"
    GAME_VERSION_CODE = "2019121229"
    UNITY_VERSION = "2022.3.47f1"

    URL_GUEST_REGISTER = "https://100067.connect.garena.com/api/v2/oauth/guest:register"
    URL_TOKEN_GRANT = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
    LOGIN_HOST = "loginbp.ppmainecoonghj.com"
    CLIENTBP_MAIN = "https://clientbp.ppmainecoonghj.com"
    CLIENTBP_IND = "https://clientbp.freefireind.in"

    REGION_LANG = {
        "ME": "ar", "IND": "hi", "ID": "id", "VN": "vi", "TH": "th",
        "BD": "bn", "PK": "ur", "TW": "zh", "CIS": "ru", "SAC": "es", "BR": "pt",
        "SG": "en", "EU": "de", "EUROPE": "de", "US": "es", "LK": "en", "NA": "es",
    }

    BRAND = "JXE"
    PASSWORD_PREFIX = "JXE"
    NICK_PREFIX = "JXE"


REGIONAL_IPS: Dict[str, List[str]] = {
    "BD": ["103.145.210.140", "103.191.178.178", "103.191.179.228", "103.205.180.12", "103.108.144.50"],
    "IND": ["103.212.144.10", "49.36.128.45", "106.51.72.18", "117.211.89.20"],
    "ME": ["178.130.120.15", "82.167.12.33", "212.100.220.14", "185.125.190.22"],
    "SG": ["103.252.112.5", "118.189.15.22", "165.225.112.44"],
    "ID": ["103.10.66.12", "180.252.88.19", "114.124.200.55"],
    "PK": ["110.37.224.15", "182.185.120.25", "39.42.110.18", "119.155.88.42"],
    "VN": ["113.161.72.18", "14.161.24.55", "171.244.18.90"],
    "TH": ["110.168.42.19", "171.96.178.44", "58.11.45.80"],
    "TW": ["114.32.45.18", "61.220.112.40"],
    "LK": ["112.134.88.15", "124.43.12.77"],
    "BR": ["177.67.80.12", "187.115.44.90", "200.147.67.142", "191.252.110.18"],
    "NA": ["172.56.21.44", "104.192.80.15", "74.125.140.22", "99.180.42.11"],
    "US": ["172.56.21.44", "104.192.80.15", "74.125.140.22", "99.180.42.11"],
    "SAC": ["181.46.120.15", "190.192.88.40", "200.75.112.18"],
    "EUROPE": ["185.60.112.15", "88.198.24.110", "195.82.146.22", "176.59.40.18"],
    "EU": ["185.60.112.15", "88.198.24.110", "195.82.146.22"],
    "CIS": ["95.165.40.18", "178.176.72.44"],
    "RU": ["95.165.40.18", "178.176.72.44"],
}


def canonical_region(region: str) -> str:
    reg = str(region or "BD").strip().upper()
    return "EUROPE" if reg == "EU" else (reg or "BD")


def registration_lang(region: str) -> str:
    reg = canonical_region(region)
    return {
        "NA": "es",
        "US": "es",
        "SAC": "es",
        "BR": "pt",
        "EUROPE": "de",
    }.get(reg, Config.REGION_LANG.get(reg, "en"))


FIELD_22 = bytes.fromhex(
    "47475245010101006d020000b260ee08e1f86b4c57f9c70f86bba26ed5d1436bcf52e142db3249d905eded757764991ca31a8373cdd26eab"
    "91b80f3f1f6f262f4f10b895d7b6937ddba30a27197453890e9da49373f736c679b8254e2f8e1623e91084a5fdd5374fe478ff99e010834553fddeb"
    "0bec4018d142e49df9bb236675b67e852f92a43586f7a7d4d0d7a197a1d4da32714dab4d069ad53214e2c33b3877420a12459738c4c619cbd815fa8"
    "78bbd104776bb3e1ac7818d5397b04a666ac57f682763ff2df31bc2f846ddc7904f3dce1bda0c4b01f9698e9166f98c84f92640abe3f6317834a42e"
    "5c12573b46842c1a6ea8fe6ca9c006dca48a2087e1f983dfb5692771e4a0b15b337ad669b1d08b40862b176bace5331b49a767375b1a8469012aa70"
    "a67b55fe71b72478201d0b3ac7269c064c960361e92ee7ba8a42cc6b582bf9b965fb388fa9172ad44c4b073ac23c02080a6bcd106b691ffdf4c7cf7"
    "1e42f2063fcf196e9bddc5e85be1fe5048eb1b31b460efbb46d76195eef9904c4cba326f2e17ff51fec17dd965aa06dadd4ab07d6966e4a7c38e8af"
    "d66dfde56c872bb87516a8f7313c797e4d80e5ad4a5f7afad95c1e0449254adae052e71a3fb98399f93ab30848e0d23252dd45e6fd41bc5fa7303df"
    "b846a8fd713a0032a0b0ae96dfba1bbe41d20abd8099e2cb7fccc329d25bd153029139ef05d090a5093ea557693c0a8d491395b8a23ca844b3887dd"
    "5dfc29ac06f4b9be87883a793211b973465e2644c4f5de02b8ab01571401203fc2740423826858cc6da0194c195d27aac4ec4b9d23d506c1501d064"
    "40aca3fc180926d75d4a004d3dff21eb4ea1e8c86e6c9627248eff953e1d192d5c8efc006a7e512388ef2ebdb72ee3ad42d719f28e8f994e12ebf4c"
    "79f2ffe3abd7408ccd2236a7b89b2606247a732c10c4"
)
KEYSTREAM = bytes([
    0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31,
    0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30,
])
MINI_CLAIM_AVATAR = bytes.fromhex("27D278C557914A29991290FC2DC8F6D2")
MINI_CHOOSE_PIC = bytes.fromhex("9BB7A317CD235254FED71EC2EBA1E718")

_FILE_LOCK = threading.Lock()
_REG_LOCK = threading.Lock()
_LAST_REG_AT = 0.0
_REG_COOLDOWN_UNTIL = 0.0
_VERSION_CACHE: Dict[str, Tuple[Dict[str, str], float]] = {}
_ACCOUNT_DEVICE_MAP: Dict[str, "DeviceProfile"] = {}
_ACCOUNT_IP_MAP: Dict[str, str] = {}


@dataclass
class HardwareSpec:
    model: str
    brand: str
    cpu: str
    gpu: str
    w: int
    h: int
    dpi: str
    ram: int
    arm64: bool


DEVICE_SPECS: List[HardwareSpec] = [
    HardwareSpec("samsung SM-A155F", "samsung", "ARM64 FP ASIMD AES | 2200 | 8", "Mali-G57 MC2", 1610, 720, "390", 5600, True),
    HardwareSpec("samsung SM-A525F", "samsung", "ARM64 FP ASIMD AES | 2300 | 8", "Adreno (TM) 618", 1610, 720, "405", 6144, True),
    HardwareSpec("samsung SM-E135F", "samsung", "ARM64 FP ASIMD AES | 2002 | 8", "Mali-G52", 1610, 720, "338", 4096, True),
    HardwareSpec("samsung SM-M135F", "samsung", "ARM64 FP ASIMD AES | 2000 | 8", "Mali-G52 MP1", 1610, 720, "400", 4096, True),
    HardwareSpec("samsung SM-G998B", "samsung", "ARM64 FP ASIMD AES | 2840 | 8", "Adreno (TM) 660", 1610, 720, "420", 8192, True),
    HardwareSpec("Redmi Note 10", "Xiaomi", "ARM64 FP ASIMD AES | 2200 | 8", "Adreno (TM) 612", 1610, 720, "409", 4096, True),
    HardwareSpec("Redmi Note 11", "Xiaomi", "ARM64 FP ASIMD AES | 2400 | 8", "Adreno (TM) 610", 1610, 720, "409", 6144, True),
    HardwareSpec("Redmi Note 12", "Xiaomi", "ARM64 FP ASIMD AES | 2800 | 8", "Adreno (TM) 610", 1610, 720, "395", 6144, True),
    HardwareSpec("Poco X3", "POCO", "ARM64 FP ASIMD AES | 2300 | 8", "Adreno (TM) 618", 1610, 720, "395", 6144, True),
    HardwareSpec("realme RMX3630", "realme", "ARM64 FP ASIMD AES | 2200 | 8", "Mali-G57 MC2", 1610, 720, "400", 6144, True),
    HardwareSpec("realme RMX3363", "realme", "ARM64 FP ASIMD AES | 2400 | 8", "Adreno (TM) 642", 1610, 720, "409", 8192, True),
    HardwareSpec("vivo V2149", "vivo", "ARM64 FP ASIMD AES | 2200 | 8", "Mali-G57 MC2", 1610, 720, "400", 6144, True),
    HardwareSpec("OPPO CPH2211", "OPPO", "ARM64 FP ASIMD AES | 2200 | 8", "Adreno (TM) 619", 1610, 720, "409", 8192, True),
    HardwareSpec("OnePlus CPH2411", "OnePlus", "ARM64 FP ASIMD AES | 2800 | 8", "Adreno (TM) 619", 1610, 720, "401", 8192, True),
]

ANDROID_VERSIONS = [
    ("Android OS 11 / API-30 (RP1A.201005.001)", "11", "30"),
    ("Android OS 12 / API-31 (SP1A.210812.016)", "12", "31"),
    ("Android OS 13 / API-33 (TQ3A.230805.001)", "13", "33"),
    ("Android OS 14 / API-34 (UP1A.231005.007)", "14", "34"),
]

NETWORKS = ["WIFI", "4G", "4G", "5G"]
REGION_CARRIERS = {
    "BD": ["Grameenphone", "Robi", "Banglalink", "airtel", "Teletalk"],
    "IND": ["airtel", "Jio 4G", "Vi India", "BSNL"],
    "PK": ["Jazz", "Zong", "Telenor", "Ufone"],
    "ID": ["Telkomsel", "Indosat", "XL Axiata", "Tri"],
}
REGION_CITIES = {
    "BD": [("Dhaka", "C"), ("Chattogram", "B"), ("Khulna", "D"), ("Sylhet", "G")],
    "IND": [("Delhi", "DL"), ("Mumbai", "MH"), ("Bengaluru", "KA"), ("Chennai", "TN")],
    "PK": [("Lahore", "PB"), ("Karachi", "SD"), ("Islamabad", "IS")],
}
SDK_VERS = ["4.0.39", "4.0.40", "4.0.41", "4.0.42", "4.0.44"]


@dataclass
class DeviceProfile:
    model: str
    brand: str
    cpu: str
    gpu: str
    gpu_full: str
    screen_w: int
    screen_h: int
    dpi: str
    ram_mb: int
    is_arm64: bool
    android_full: str
    android_version: str
    api_level: str
    operator: str
    network: str
    sdk: str
    device_id: str
    uuid: str
    lib_path: str
    apk_path: str
    apk_sig: str
    city: str
    state_code: str


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def is_ban_indicator(raw: Any) -> bool:
    s = raw.decode("latin1", errors="ignore") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    s = s.lower()
    return any(k in s for k in (
        "protection bypass", "account banned", "suspended",
        "frozen", "cheat", "permanently banned", "modifiers",
    ))


def aes_encrypt(data: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(Config.AES_KEY), modes.CBC(Config.AES_IV), backend=default_backend())
    enc = cipher.encryptor()
    pad_len = 16 - (len(data) % 16)
    return enc.update(data + bytes([pad_len] * pad_len)) + enc.finalize()


def encode_varint(n: int) -> bytes:
    n = int(n) & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _read_varint(buf: bytes, pos: int) -> Tuple[Optional[int], int]:
    val = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 63:
            return None, pos
    return None, pos


def build_proto(fields: Dict[int, Any]) -> bytes:
    out = bytearray()
    for fn in sorted(int(k) for k in fields.keys()):
        val = fields[fn]
        if val is None:
            continue
        if isinstance(val, bool):
            out.extend(encode_varint((fn << 3) | 0))
            out.extend(encode_varint(1 if val else 0))
        elif isinstance(val, int):
            out.extend(encode_varint((fn << 3) | 0))
            out.extend(encode_varint(val))
        elif isinstance(val, (str, bytes, bytearray)):
            ev = val.encode("utf-8") if isinstance(val, str) else bytes(val)
            out.extend(encode_varint((fn << 3) | 2))
            out.extend(encode_varint(len(ev)))
            out.extend(ev)
        elif isinstance(val, dict):
            nested = build_proto(val)
            out.extend(encode_varint((fn << 3) | 2))
            out.extend(encode_varint(len(nested)))
            out.extend(nested)
    return bytes(out)


def decode_proto_tree(buf: bytes, depth: int = 0) -> Tuple[Optional[Dict[int, Any]], int]:
    if not buf or depth > 14:
        return None, 0
    out: Dict[int, Any] = {}
    pos = 0
    n = len(buf)
    while pos < n:
        key, pos = _read_varint(buf, pos)
        if not key:
            return None, 0
        fn, wt = key >> 3, key & 7
        if fn == 0:
            return None, 0
        if wt == 0:
            v, pos = _read_varint(buf, pos)
            if v is None:
                return None, 0
            val: Any = v
        elif wt == 1:
            if pos + 8 > n:
                return None, 0
            val = int.from_bytes(buf[pos:pos + 8], "little")
            pos += 8
        elif wt == 2:
            ln, pos = _read_varint(buf, pos)
            if ln is None or ln < 0 or pos + ln > n:
                return None, 0
            raw = buf[pos:pos + ln]
            pos += ln
            if not raw:
                val = ""
            else:
                nested, consumed = decode_proto_tree(raw, depth + 1)
                if nested is not None and consumed == len(raw):
                    val = nested
                else:
                    try:
                        s = raw.decode("utf-8")
                        val = s if "\ufffd" not in s else raw.hex()
                    except UnicodeDecodeError:
                        val = raw.hex()
        elif wt == 5:
            if pos + 4 > n:
                return None, 0
            val = int.from_bytes(buf[pos:pos + 4], "little")
            pos += 4
        else:
            return None, 0
        out[fn] = val
    return (out, pos) if pos == n else (None, 0)


def parse_proto_response(raw: bytes) -> Dict[int, Any]:
    if not raw:
        return {}
    offsets = [0, 64] + [o for o in range(1, min(128, len(raw))) if o != 64]
    for off in offsets:
        if off >= len(raw):
            continue
        tree, consumed = decode_proto_tree(raw[off:])
        if tree is not None and consumed == len(raw) - off:
            return tree
    return {}


def _deterministic_uuid(seed: str) -> str:
    h = hashlib.sha256(seed.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


def _deterministic_ip(seed: str, region: str) -> str:
    h = hashlib.sha256(f"ip:{region}:{seed}".encode()).digest()
    reg = canonical_region(region)
    pool = REGIONAL_IPS.get(reg) or REGIONAL_IPS.get(region.upper()) or REGIONAL_IPS["BD"]
    ip = pool[h[0] % len(pool)]
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{1 + (h[1] % 253)}.{2 + (h[2] % 251)}"
    return ip


def build_device(region: str, seed: Optional[str] = None) -> DeviceProfile:
    reg = canonical_region(region)
    is_ind = reg in ("IND", "IN")
    eff_seed = seed or str(uuid.uuid4())
    h = hashlib.sha256(f"dev-profile:{reg}:{eff_seed}".encode()).digest()
    spec = DEVICE_SPECS[int.from_bytes(h[0:2], "big") % len(DEVICE_SPECS)]
    android_full, android_ver, api_level = ANDROID_VERSIONS[int.from_bytes(h[2:4], "big") % len(ANDROID_VERSIONS)]
    carriers = REGION_CARRIERS.get(reg, REGION_CARRIERS["BD"])
    cities = REGION_CITIES.get(reg, REGION_CITIES["IND"] if is_ind else REGION_CITIES["BD"])
    operator = carriers[h[6] % len(carriers)]
    city, state_code = cities[h[8] % len(cities)]
    network = NETWORKS[h[10] % len(NETWORKS)]
    sdk = SDK_VERS[h[12] % len(SDK_VERS)]
    uid_uuid = _deterministic_uuid(f"ad:{eff_seed}")
    dev_uuid = _deterministic_uuid(f"dev:{eff_seed}")
    gpu_full = (
        "OpenGL ES 3.2 v1.r38p1" if "Mali" in spec.gpu
        else "OpenGL ES 3.2 V@0615.98 (GIT@0c393b63cf, I94e2bd5684, 1746191168) (Date:05/02/25)"
    )
    apk_sig = "dd9d4c174e0472d34b7fd34bd5924bc9" if is_ind else "b8e0cd5e295eee42f5860d3c86e483dd"
    if is_ind:
        lib_path = "/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/lib/arm64"
        apk_path = f"{apk_sig}|/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/base.apk"
    else:
        lib_path = "/data/app/~~vedwAbbHwtiShSYZg7WYSg==/com.dts.freefireth-wUl0d9zHDdl9ByuesHW2xQ==/lib/arm64"
        apk_path = f"{apk_sig}|/data/app/~~vedwAbbHwtiShSYZg7WYSg==/com.dts.freefireth-wUl0d9zHDdl9ByuesHW2xQ==/base.apk"
    return DeviceProfile(
        model=spec.model, brand=spec.brand, cpu=spec.cpu, gpu=spec.gpu, gpu_full=gpu_full,
        screen_w=spec.w, screen_h=spec.h, dpi=spec.dpi, ram_mb=spec.ram, is_arm64=spec.arm64,
        android_full=android_full, android_version=android_ver, api_level=api_level,
        operator=operator, network=network, sdk=sdk, device_id=f"02-{dev_uuid}",
        uuid=uid_uuid, lib_path=lib_path, apk_path=apk_path, apk_sig=apk_sig,
        city=city, state_code=state_code,
    )


def get_device_for_account(uid_key: str, region: str) -> Tuple[DeviceProfile, str]:
    key = str(uid_key).strip()
    reg = canonical_region(region)
    if key in _ACCOUNT_DEVICE_MAP:
        return _ACCOUNT_DEVICE_MAP[key], _ACCOUNT_IP_MAP[key]
    dev = build_device(reg, key)
    ip = _deterministic_ip(key, reg)
    _ACCOUNT_DEVICE_MAP[key] = dev
    _ACCOUNT_IP_MAP[key] = ip
    with _FILE_LOCK:
        devs: Dict[str, Any] = {}
        if os.path.exists(DEVICES_FILE):
            try:
                with open(DEVICES_FILE, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, dict):
                        devs = loaded
            except Exception:
                devs = {}
        devs[key] = {
            "unique_device_id": dev.device_id,
            "client_ip": ip,
            "brand": dev.brand,
            "model": dev.model,
            "gpu_renderer": dev.gpu,
            "gpu_version": dev.gpu_full,
            "system_software": dev.android_full,
        }
        try:
            tmp = DEVICES_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(devs, f, indent=2)
            os.replace(tmp, DEVICES_FILE)
        except Exception:
            pass
    return dev, ip


def fetch_version_config(region: str = "BD") -> Dict[str, str]:
    reg = canonical_region(region)
    cached = _VERSION_CACHE.get(reg)
    if cached and time.time() - cached[1] < 7200:
        return cached[0]
    is_ind = reg in ("IND", "IN")
    def_ver = "1.134.14" if is_ind else Config.GAME_VERSION
    def_code = "2019121269" if is_ind else Config.GAME_VERSION_CODE
    def_sign = "1.6168622e0868ddbd" if is_ind else "1.7808b26c4b1c200c"
    lang = registration_lang(reg)
    url = (
        f"https://version.ggwhitehawk.com/live/ver.php?version={def_ver}"
        f"&lang={lang}&device=android&channel=android&appstore=googleplay"
        f"&region={'IND' if is_ind else reg}&whitelist_version=1.3.0&whitelist_sp_version=1.0.0"
    )
    cfg = {
        "release_version": Config.RELEASE_VER,
        "client_version": def_ver,
        "client_version_code": def_code,
        "server_url": f"https://{Config.LOGIN_HOST}",
        "vercfg_sign": def_sign,
    }
    try:
        r = requests.get(url, timeout=5, verify=False)
        if r.status_code == 200:
            d = r.json()
            if d and d.get("server_url"):
                cfg["server_url"] = str(d["server_url"]).rstrip("/")
    except Exception:
        pass
    _VERSION_CACHE[reg] = (cfg, time.time())
    return cfg


def generate_random_name(prefix: str = "JXE") -> str:
    clean = (prefix or "JXE").strip().rstrip("_")
    suffix = "".join(random.choices(string.ascii_uppercase + string.digits, k=6))
    return f"{clean}{suffix}"[:12]


def generate_password() -> str:
    return hashlib.sha256(f"{uuid.uuid4()}{time.time()}".encode()).hexdigest()[:16].upper()


def _build_login_fields(
    dev: DeviceProfile, client_ip: str, reg_upper: str, sync_str: str,
    open_id: str, access_token: str, cfg: Dict[str, str],
) -> Dict[int, Any]:
    is_ind = reg_upper in ("IND", "IN")
    return {
        3: sync_str, 4: "free fire", 5: 1, 7: cfg["client_version"],
        8: dev.android_full, 9: "Handheld", 10: dev.operator, 11: "CarrierDataNetwork",
        12: 1610, 13: 720, 14: dev.dpi, 15: dev.cpu, 16: dev.ram_mb, 17: dev.gpu,
        18: dev.gpu_full, 19: f"Google|{dev.uuid}", 20: client_ip, 21: registration_lang(reg_upper),
        22: open_id, 23: "8", 24: "Handheld", 25: dev.model,
        26: "IND" if is_ind else reg_upper, 29: access_token, 30: 1,
        41: dev.operator, 42: dev.network, 57: dev.apk_sig,
        60: 105308, 61: 77339, 62: 2425, 64: 77467, 65: 105308, 66: 77467, 67: 105308,
        73: 2, 74: dev.lib_path, 76: 1, 77: dev.apk_path, 78: 3, 79: 2,
        81: "64" if dev.is_arm64 else "32", 83: cfg["client_version_code"],
        85: 3, 86: "OpenGLES2", 87: 4095, 88: 8, 90: dev.city, 91: dev.state_code,
        92: 8275, 93: "android",
        94: "KqsHTykz1XBsfccARJSxYfdKw6dK6AInm/WiC1b9HlKGY07MKTY1Ox4IlqPSh0HL7zhh8rOXQaA5iQO8RQnaFYqWqVMogItwQCHAtpYtwIyhWJzQ",
        95: 111207, 96: '{"cur_rate":[60,90,120],"support_etc2":false}',
        97: 1, 99: "4", 100: "4", 102: bytes.fromhex("4a00124f025c0f0231"),
        103: 1, 104: 44246, 105: 1,
        106: (
            "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|dff941d41e6e3a9e76f05ed71fdc8d87"
            if is_ind else
            "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066"
        ),
        107: cfg["vercfg_sign"],
    }


def build_login_and_data_payloads(
    access_token: str,
    open_id: str,
    platform: Any,
    game_version: str,
    lang_code: str = "en",
    region: str = "BD",
    client_ip: Optional[str] = None,
    device_id: Optional[str] = None,
    device_profile: Optional[Dict[str, Any]] = None,
    client_version_code: Optional[str] = None,
) -> Tuple[bytes, bytes]:
    reg_upper = canonical_region(region)
    cfg = dict(fetch_version_config(reg_upper))
    cfg["client_version"] = game_version or cfg["client_version"]
    if client_version_code:
        cfg["client_version_code"] = str(client_version_code)

    seed = str(device_id or open_id or uuid.uuid4())
    dev, default_ip = get_device_for_account(seed, reg_upper)
    ip = client_ip if (client_ip and client_ip != "direct") else default_ip
    sync_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    fields = _build_login_fields(dev, ip, reg_upper, sync_str, str(open_id), str(access_token), cfg)
    fields[21] = lang_code or registration_lang(reg_upper)
    if platform is not None:
        fields[23] = str(platform)

    enc_ml = aes_encrypt(build_proto(fields))
    data_fields = dict(fields)
    data_fields[99] = "0"
    data_fields[103] = 1
    enc_ld = aes_encrypt(build_proto(data_fields))
    return enc_ml, enc_ld


def _save_account_record(data: Dict[str, Any], output_filename: Optional[str] = None) -> None:
    filename = output_filename or Config.ACCOUNTS_FILE
    with _FILE_LOCK:
        existing: List[Dict[str, Any]] = []
        if os.path.exists(filename):
            try:
                with open(filename, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, list):
                        existing = loaded
            except Exception:
                existing = []
        if any(str(a.get("uid")) == str(data.get("uid")) for a in existing):
            return
        existing.append(data)
        tmp = filename + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(existing, f, indent=2)
        os.replace(tmp, filename)


def _jitter_sleep(min_ms: int, max_ms: int) -> None:
    time.sleep(random.uniform(min_ms, max_ms) / 1000.0)


class AccountGenerator:
    @classmethod
    def create_one(
        cls,
        region: str = "BD",
        prefix: str = "JXE",
        session: Optional[requests.Session] = None,
        custom_password: Optional[str] = None,
        output_filename: Optional[str] = None,
        active_mode: bool = True,
        callback=None,
    ) -> Optional[Dict[str, Any]]:
        global _LAST_REG_AT, _REG_COOLDOWN_UNTIL
        sess = session or requests.Session()
        reg_upper = canonical_region(region)
        is_ind = reg_upper in ("IND", "IN")
        lang = registration_lang(reg_upper)
        cfg = fetch_version_config(reg_upper)
        login_base = cfg["server_url"]

        password = custom_password or f"{(prefix or 'JXE').strip()}_{generate_password()}"
        reg_dev = build_device(reg_upper, str(uuid.uuid4()))
        reg_ua = (
            f"GarenaMSDK/{reg_dev.sdk}({reg_dev.model};Android {reg_dev.android_version};"
            f"{lang};{reg_upper};app {cfg['client_version']} {cfg['client_version_code']};)"
        )

        with _REG_LOCK:
            now = time.time()
            wait_until = max(_LAST_REG_AT + 1.8 + random.uniform(0.2, 0.7), _REG_COOLDOWN_UNTIL)
            if wait_until > now:
                time.sleep(wait_until - now)
            _LAST_REG_AT = time.time()

        reg_payload = json.dumps({
            "app_id": Config.APP_ID, "client_type": 2,
            "password": password, "source": 2,
        }, separators=(",", ":"))
        reg_sig = hmac.new(Config.API_HEX_KEY.encode(), reg_payload.encode(), hashlib.sha256).hexdigest()
        r_resp = sess.post(
            Config.URL_GUEST_REGISTER,
            headers={
                "User-Agent": reg_ua,
                "Authorization": f"Signature {reg_sig}",
                "Content-Type": "application/json; charset=utf-8",
                "Host": "100067.connect.garena.com",
            },
            data=reg_payload.encode("utf-8"),
            verify=False,
            timeout=10,
        )
        if r_resp.status_code == 429:
            with _REG_LOCK:
                _REG_COOLDOWN_UNTIL = max(_REG_COOLDOWN_UNTIL, time.time() + 12.0)
            if callback:
                callback("[429 RATE LIMIT] Backing off...")
            return None
        r_json = r_resp.json() if r_resp.content else {}
        uid = str(r_json.get("data", {}).get("uid") or "")
        if r_resp.status_code != 200 or not uid:
            return None

        dev, client_ip = get_device_for_account(uid, reg_upper)
        coherent_ua = (
            f"GarenaMSDK/{dev.sdk}({dev.model};Android {dev.android_version};"
            f"{lang};{reg_upper};app {cfg['client_version']} {cfg['client_version_code']};)"
        )
        _jitter_sleep(80, 180)

        tok_payload = json.dumps({
            "client_id": Config.APP_ID, "client_secret": Config.CLIENT_SECRET,
            "client_type": 2, "device_id": dev.device_id,
            "password": password, "response_type": "token", "uid": int(uid),
        }, separators=(",", ":"))
        tok_sig = hmac.new(Config.API_HEX_KEY.encode(), tok_payload.encode(), hashlib.sha256).hexdigest()
        t_resp = sess.post(
            Config.URL_TOKEN_GRANT,
            headers={
                "User-Agent": coherent_ua,
                "Authorization": f"Signature {tok_sig}",
                "Content-Type": "application/json; charset=utf-8",
                "Host": "100067.connect.garena.com",
            },
            data=tok_payload.encode("utf-8"),
            verify=False,
            timeout=10,
        )
        t_json = t_resp.json() if t_resp.content else {}
        open_id = t_json.get("data", {}).get("open_id") or ""
        access_token = t_json.get("data", {}).get("access_token") or ""
        if t_resp.status_code != 200 or not open_id or not access_token:
            return None

        _jitter_sleep(80, 160)
        now_dt = datetime.now(timezone.utc)
        sync_ts = int(now_dt.timestamp())
        sync_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        nick = generate_random_name(prefix)
        f14 = bytes((open_id.encode("latin1")[i] ^ KEYSTREAM[i % len(KEYSTREAM)]) & 0xFF for i in range(len(open_id)))

        unity_hdrs = {
            "User-Agent": f"UnityPlayer/{Config.UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "X-GA": "v1 1",
            "X-GA-SV": str(sync_ts),
            "ReleaseVersion": cfg["release_version"],
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Unity-Version": Config.UNITY_VERSION,
        }
        mreg_ok = False
        for _ in range(2):
            reg_proto = build_proto({
                1: nick, 2: access_token, 3: open_id, 5: 102000007,
                6: 4, 7: 1, 13: 1, 14: f14, 15: lang, 16: 1, 22: FIELD_22,
            })
            mr = sess.post(
                f"{login_base}/MajorRegister",
                headers={**unity_hdrs, "Authorization": f"Bearer {access_token}"},
                data=aes_encrypt(reg_proto),
                verify=False,
                timeout=10,
            )
            if mr.status_code == 200 and "DIRTY_NAME" not in mr.text:
                mreg_ok = True
                break
            nick = f"PLR{random.randint(100000, 999999)}"
        if not mreg_ok:
            return None

        _jitter_sleep(140, 260)
        login_payload = aes_encrypt(build_proto(
            _build_login_fields(dev, client_ip, reg_upper, sync_str, open_id, access_token, cfg)
        ))
        ml = sess.post(f"{login_base}/MajorLogin", headers=unity_hdrs, data=login_payload, verify=False, timeout=10)
        if ml.status_code in (403,) or is_ban_indicator(ml.content):
            if callback:
                callback(f"[BANNED/FLAGGED] UID {uid} blocked on MajorLogin")
            return None
        tree = parse_proto_response(ml.content)
        jwt_token = tree.get(8) if isinstance(tree.get(8), str) else ""
        if not jwt_token:
            return None

        raw_srv = tree.get(10) if isinstance(tree.get(10), str) else ""
        srv_url = (raw_srv if raw_srv.startswith("http") else f"https://{raw_srv}").rstrip("/") if raw_srv else (
            Config.CLIENTBP_IND if is_ind else Config.CLIENTBP_MAIN
        )
        account_id = str(tree.get(1) or "")
        try:
            payload_b64 = jwt_token.split(".")[1]
            payload_b64 += "=" * (-len(payload_b64) % 4)
            account_id = str(json.loads(base64.urlsafe_b64decode(payload_b64)).get("account_id") or account_id)
        except Exception:
            pass

        level, exp = 1, 0
        if active_mode:
            gld = sess.post(
                f"{srv_url}/GetLoginData",
                headers={**unity_hdrs, "Authorization": f"Bearer {jwt_token}"},
                data=login_payload,
                verify=False,
                timeout=10,
            )
            if gld.ok:
                gt = parse_proto_response(gld.content)
                nick = gt.get(4) if isinstance(gt.get(4), str) and gt.get(4) else nick
                level = int(gt.get(6) or 2)
                exp = int(gt.get(7) or 0)
            onboard_hdrs = {**unity_hdrs, "Authorization": f"Bearer {jwt_token}"}
            sess.post(f"{srv_url}/GiveAccountNewbieRoles", headers=onboard_hdrs, data=aes_encrypt(build_proto({1: 1})), verify=False, timeout=8)
            sess.post(f"{srv_url}/ClaimAvatarProficiencyAward", headers=onboard_hdrs, data=MINI_CLAIM_AVATAR, verify=False, timeout=8)
            _jitter_sleep(140, 240)
            sess.post(f"{srv_url}/ChooseHeadPic", headers=onboard_hdrs, data=MINI_CHOOSE_PIC, verify=False, timeout=8)

        record = {
            "uid": uid,
            "password": password,
            "account_id": account_id,
            "name": nick,
            "region": reg_upper,
            "date_created": now_str(),
            "jwt_token": jwt_token,
            "server_url": srv_url,
            "open_id": open_id,
            "access_token": access_token,
            "release_version": cfg["release_version"],
            "client_version": cfg["client_version"],
            "client_version_code": cfg["client_version_code"],
            "device_model": dev.model,
            "device_id": dev.device_id,
            "activation": bool(active_mode),
            "activated": bool(active_mode),
            "status": "ACTIVE" if active_mode else "NON-ACTIVE",
            "level": level,
            "exp": exp,
        }
        _save_account_record(record, output_filename)
        return record

    @classmethod
    def generate_batch(
        cls,
        count: int = 4,
        region: str = "BD",
        prefix: str = "JXE",
        active_mode: bool = True,
        callback=None,
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        cb_lock = threading.Lock()

        def _emit(msg: str):
            if callback:
                with cb_lock:
                    callback(msg)

        def _worker(idx: int) -> Optional[Dict[str, Any]]:
            time.sleep((idx - 1) * 0.45)
            acc = cls.create_one(region=region, prefix=prefix, active_mode=active_mode, callback=_emit)
            if acc:
                _emit(f"[OK] [{idx}/{count}] {acc['name']} | UID: {acc['uid']}")
                return acc
            return None

        max_workers = min(max(1, count), 2)
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [pool.submit(_worker, i) for i in range(1, count + 1)]
            for fut in as_completed(futures):
                try:
                    acc = fut.result()
                    if acc:
                        results.append(acc)
                except Exception:
                    pass
        return results


if __name__ == "__main__":
    res = AccountGenerator.generate_batch(count=4, region="BD", prefix="JXE", callback=print)
    print(f"Done: {len(res)} accounts")
