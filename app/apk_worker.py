#!/usr/bin/env python3
"""
threadBOX APK analysis worker, v2 (fast + expert modes).

Usage:
    python apk_worker.py app.apk [--mode fast|expert] [--no-model]
                                 [--no-cache] [--yara-dir DIR]

Environment:
    THREADBOX_CACHE_DIR   cache finished reports by SHA-256 (optional)
    THREADBOX_YARA_DIR    same as --yara-dir

Output contract: the LAST line written to stdout is a single JSON object.
Everything else (logs, timings) goes to stderr.

Design notes
------------
* Static analysis only. The sample is never executed.
* No AnalyzeAPK() and no cross-reference graph: permissions and manifest
  come from androguard's light APK class, code indicators come from exact
  lookups in the DEX string tables.
* Two independent signals are reported separately and then combined:
    - heuristic score: explainable rules, every point has evidence
    - model score:     malware probability from the transformer model
  If the model is unavailable the report says so and confidence drops.
* The weights below are NOT calibrated. Validate them on labelled samples
  (see eval_apks.py) before relying on the verdict.
"""

import os
import re
import sys
import json
import math
import time
import zipfile
import hashlib
import argparse
import traceback
from collections import Counter
from urllib.parse import urlparse

WORKER_VERSION = "2.0"
MODEL_NAME = "Hachirou18/NyerAndroidMalware"
MAX_TOKENS = 512

# Safety limits (zip bombs, absurd samples)
MAX_ENTRIES = 50_000
MAX_DEX_FILE = 120 * 1024 * 1024
MAX_DEX_TOTAL = 300 * 1024 * 1024
MAX_MAGIC_CHECKS = 3000


def tlog(label, start):
    print(f"[timing] {label}: {time.time() - start:.2f}s", file=sys.stderr)


# ---------------------------------------------------------------------------
# Rule tables
# ---------------------------------------------------------------------------
def X(name):
    """Exact DEX string-table entry: uleb length byte + MUTF-8 data + NUL."""
    b = name.encode()
    return bytes([len(b)]) + b + b"\x00"


def C(text):
    return text.encode()


# permission -> (points, note)
PERMISSION_RULES = {
    "SEND_SMS": (6, "Can send SMS (premium-rate fraud, spreading)"),
    "RECEIVE_SMS": (4, "Can intercept incoming SMS (OTP theft)"),
    "READ_SMS": (5, "Can read SMS (OTP / data theft)"),
    "WRITE_SMS": (3, "Can write SMS"),
    "BIND_ACCESSIBILITY_SERVICE": (6, "Accessibility service (UI control, keylogging)"),
    "BIND_DEVICE_ADMIN": (6, "Device administrator (hard to uninstall, lock/wipe)"),
    "BIND_NOTIFICATION_LISTENER_SERVICE": (4, "Reads all notifications (OTP theft)"),
    "SYSTEM_ALERT_WINDOW": (4, "Draw over other apps (overlay phishing)"),
    "REQUEST_INSTALL_PACKAGES": (4, "Can prompt to install other APKs (dropper)"),
    "INSTALL_PACKAGES": (8, "Silent package install"),
    "DELETE_PACKAGES": (4, "Can uninstall apps"),
    "READ_CALL_LOG": (3, "Reads call history"),
    "PROCESS_OUTGOING_CALLS": (3, "Monitors / redirects outgoing calls"),
    "RECORD_AUDIO": (2, "Records audio"),
    "READ_CONTACTS": (2, "Reads contacts"),
    "CALL_PHONE": (2, "Places calls without dialer"),
    "READ_PRIVILEGED_PHONE_STATE": (3, "Privileged phone identifiers"),
    "MANAGE_EXTERNAL_STORAGE": (3, "All-files access"),
    "WRITE_SETTINGS": (2, "Changes system settings"),
    "DISABLE_KEYGUARD": (3, "Disables lock screen"),
    "KILL_BACKGROUND_PROCESSES": (2, "Kills other processes (AV evasion)"),
    "GET_TASKS": (2, "Sees running apps"),
    "QUERY_ALL_PACKAGES": (2, "Enumerates all installed apps"),
    "MOUNT_UNMOUNT_FILESYSTEMS": (3, "Mounts filesystems"),
    "RECEIVE_BOOT_COMPLETED": (1, "Starts at boot (persistence)"),
}

# (permissions that must all be present, points, id, description)
PERMISSION_COMBOS = [
    (("SEND_SMS", "RECEIVE_SMS"), 6, "combo_sms_trojan",
     "SMS send + receive: classic SMS trojan / OTP-stealer pattern"),
    (("SEND_SMS", "READ_SMS"), 4, "combo_sms_read_send",
     "SMS read + send: can read and forward messages"),
    (("SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE"), 8, "combo_overlay_a11y",
     "Overlay + accessibility: banking-trojan pattern"),
    (("REQUEST_INSTALL_PACKAGES", "RECEIVE_BOOT_COMPLETED", "INTERNET"), 3,
     "combo_dropper", "Install packages + boot start + internet: dropper pattern"),
]

# Code indicators found through exact DEX string lookups.
INDICATORS = [
    dict(id="sms_send", cat="code", sev="medium", pts=4,
         desc="Sends SMS from code",
         all=[C("Landroid/telephony/SmsManager;")],
         any=[X("sendTextMessage"), X("sendMultipartTextMessage")]),
    dict(id="sms_intercept", cat="code", sev="high", pts=6,
         desc="Listens for incoming SMS and can abort the broadcast",
         all=[C("android.provider.Telephony.SMS_RECEIVED"), X("abortBroadcast")]),
    dict(id="sms_pdu", cat="code", sev="low", pts=2,
         desc="Builds SMS from raw PDUs", all=[X("createFromPdu")]),
    dict(id="dex_classloader", cat="code", sev="medium", pts=3,
         desc="Loads code at runtime (DexClassLoader)",
         all=[C("Ldalvik/system/DexClassLoader;")]),
    dict(id="dex_inmemory", cat="code", sev="medium", pts=4,
         desc="Loads DEX from memory (InMemoryDexClassLoader)",
         all=[C("Ldalvik/system/InMemoryDexClassLoader;")]),
    dict(id="runtime_exec", cat="code", sev="low", pts=2,
         desc="Executes shell commands (Runtime.exec)",
         all=[C("Ljava/lang/Runtime;"), X("exec")]),
    dict(id="root_paths", cat="code", sev="low", pts=1,
         desc="References su binaries (root check or root use)",
         any=[b"/system/xbin/su", b"/system/bin/su", b"/sbin/su"]),
    dict(id="a11y_service", cat="code", sev="medium", pts=2,
         desc="Implements an AccessibilityService",
         all=[C("Landroid/accessibilityservice/AccessibilityService;")]),
    dict(id="a11y_gestures", cat="code", sev="medium", pts=2,
         desc="Performs automated gestures / clicks",
         all=[C("Landroid/accessibilityservice/AccessibilityService;")],
         any=[X("dispatchGesture"), X("performGlobalAction")]),
    dict(id="device_admin_abuse", cat="code", sev="high", pts=5,
         desc="Uses DevicePolicyManager to lock / reset / wipe",
         all=[C("Landroid/app/admin/DevicePolicyManager;")],
         any=[X("lockNow"), X("resetPassword"), X("wipeData")]),
    dict(id="device_ids", cat="code", sev="medium", pts=3,
         desc="Collects several device identifiers (IMEI, IMSI, SIM, number)",
         min_of=(3, [X("getDeviceId"), X("getSubscriberId"),
                     X("getSimSerialNumber"), X("getLine1Number"), X("getImei")])),
    dict(id="app_enum", cat="code", sev="low", pts=1,
         desc="Enumerates installed apps",
         any=[X("getInstalledPackages"), X("getInstalledApplications")]),
    dict(id="apk_install_mime", cat="code", sev="medium", pts=2,
         desc="Can trigger installation of an APK",
         all=[b"application/vnd.android.package-archive"]),
    dict(id="anti_debug", cat="code", sev="low", pts=1,
         desc="Checks for an attached debugger",
         all=[C("Landroid/os/Debug;"), X("isDebuggerConnected")]),
    dict(id="anti_hook", cat="code", sev="medium", pts=2,
         desc="Looks for Xposed / Frida (anti-analysis)",
         any=[b"de/robv/android/xposed", b"re.frida.server",
              b"frida-server", b"libfrida"]),
    dict(id="screen_capture", cat="code", sev="medium", pts=2,
         desc="Captures the screen (MediaProjection)",
         all=[C("Landroid/media/projection/MediaProjection;")]),
    dict(id="notif_listener", cat="code", sev="medium", pts=2,
         desc="Implements NotificationListenerService",
         all=[C("Landroid/service/notification/NotificationListenerService;")]),
    dict(id="js_bridge", cat="code", sev="low", pts=1,
         desc="Exposes a JavaScript bridge in WebView",
         all=[X("addJavascriptInterface")]),
    dict(id="reflection", cat="code", sev="info", pts=0,
         desc="Uses reflection (very common, informational)",
         all=[C("Ljava/lang/reflect/Method;"), X("invoke")]),
    dict(id="crypto", cat="code", sev="info", pts=0,
         desc="Uses javax.crypto (informational)",
         all=[C("Ljavax/crypto/Cipher;")]),
]
ALL_TOKENS = set()
for _i in INDICATORS:
    ALL_TOKENS.update(_i.get("all", []))
    ALL_TOKENS.update(_i.get("any", []))
    if "min_of" in _i:
        ALL_TOKENS.update(_i["min_of"][1])

API_RE = re.compile(rb"L(?:android|java|javax|dalvik)/[A-Za-z0-9_/$]{3,100};")
SHORT_IDENT_RE = re.compile(rb"L[a-z]{1,2}(?:/[a-z]{1,2}){1,3};")
URL_RE = re.compile(rb"https?://[A-Za-z0-9\-._~:/?#@!$&()*+,;=%]{4,200}")
IP_RE = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")

BENIGN_HOST_SUFFIXES = (
    "schemas.android.com", "w3.org", "android.com", "google.com",
    "googleapis.com", "gstatic.com", "apache.org", "xmlpull.org",
    "mozilla.org", "example.com", "googleusercontent.com", "firebaseio.com",
    "crashlytics.com", "facebook.com", "github.com", "oracle.com",
    "sun.com", "xml.org", "ietf.org", "unicode.org",
)
SUSPICIOUS_HOST_SUFFIXES = (
    "api.telegram.org", "pastebin.com", "paste.ee", "transfer.sh",
    "anonfiles.com", "discord.com", "discordapp.com", "ngrok.io",
    "ngrok-free.app", "duckdns.org", "no-ip.com", "no-ip.biz", "bit.ly",
    "tinyurl.com", "is.gd", "cutt.ly",
)

CATEGORY_CAPS = {
    "permissions": 20, "code": 30, "payload": 15, "network": 12,
    "certificate": 5, "yara": 20, "manifest": 3,
}
KNOWN_BINARY_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp3", ".mp4", ".ogg",
    ".wav", ".zip", ".gz", ".ttf", ".otf", ".woff", ".woff2", ".pb",
    ".tflite", ".bin", ".dat", ".obb", ".arsc", ".jar",
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def file_hashes(path):
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(),
            "sha256": sha256.hexdigest()}


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def pretty_token(tok):
    if tok.endswith(b"\x00") and len(tok) >= 3 and tok[0] == len(tok) - 2:
        tok = tok[1:-1]
    return tok.decode("utf-8", "ignore")


def finding(fid, cat, sev, pts, desc, evidence=None):
    return {"id": fid, "category": cat, "severity": sev, "points": pts,
            "description": desc, "evidence": evidence or []}


# ---------------------------------------------------------------------------
# Manifest / certificate (androguard light APK class)
# ---------------------------------------------------------------------------
def load_apk(apk_path):
    try:
        from androguard.core.apk import APK                 # androguard >= 4
    except ImportError:
        from androguard.core.bytecodes.apk import APK       # androguard 3.x
    return APK(apk_path)


def get_permissions(apk):
    try:
        return list(dict.fromkeys(apk.get_permissions() or []))
    except Exception as e:
        print(f"[warn] permissions: {e}", file=sys.stderr)
        return []


def manifest_info(apk):
    def g(name, *a):
        try:
            return getattr(apk, name)(*a)
        except Exception:
            return None

    info = {
        "package": g("get_package"),
        "app_name": g("get_app_name"),
        "version_name": g("get_androidversion_name"),
        "version_code": g("get_androidversion_code"),
        "min_sdk": g("get_min_sdk_version"),
        "target_sdk": g("get_target_sdk_version"),
        "main_activity": g("get_main_activity"),
    }
    for key, fn in (("activities", "get_activities"), ("services", "get_services"),
                    ("receivers", "get_receivers"), ("providers", "get_providers")):
        vals = list(g(fn) or [])
        info[key + "_count"] = len(vals)
        info[key] = vals[:50]
    try:
        xml = apk.get_android_manifest_xml()
        ns = "{http://schemas.android.com/apk/res/android}"
        app = xml.find("application")
        info["debuggable"] = app is not None and app.get(ns + "debuggable") == "true"
        info["allow_backup"] = None if app is None else app.get(ns + "allowBackup")
        info["cleartext_traffic"] = None if app is None else app.get(ns + "usesCleartextTraffic")
        exported = []
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for el in xml.iter(tag):
                exp = el.get(ns + "exported")
                if exp == "true" or (exp is None and el.find("intent-filter") is not None):
                    exported.append({"type": tag, "name": el.get(ns + "name")})
        info["exported_count"] = len(exported)
        info["exported_components"] = exported[:50]
    except Exception as e:
        info["xml_error"] = str(e)
    return info


def certificate_info(apk):
    out = {"signed": None, "v1": None, "v2": None, "v3": None, "certificates": []}
    for key, fn in (("signed", "is_signed"), ("v1", "is_signed_v1"),
                    ("v2", "is_signed_v2"), ("v3", "is_signed_v3")):
        try:
            out[key] = bool(getattr(apk, fn)())
        except Exception:
            pass
    try:
        for c in list(apk.get_certificates())[:5]:
            subject = c.subject.human_friendly
            issuer = c.issuer.human_friendly
            out["certificates"].append({
                "subject": subject,
                "issuer": issuer,
                "self_signed": subject == issuer,
                "sha256": hashlib.sha256(c.dump()).hexdigest(),
                "not_before": str(c["tbs_certificate"]["validity"]["not_before"].native),
                "not_after": str(c["tbs_certificate"]["validity"]["not_after"].native),
                "debug_cert": "android debug" in subject.lower(),
            })
    except Exception as e:
        out["error"] = str(e)
    return out


# ---------------------------------------------------------------------------
# Archive scanning
# ---------------------------------------------------------------------------
def open_apk_zip(path):
    zf = zipfile.ZipFile(path)
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise ValueError(f"archive has too many entries ({len(infos)})")
    if "AndroidManifest.xml" not in {i.filename for i in infos}:
        raise ValueError("AndroidManifest.xml missing - not a valid APK")
    return zf, infos


def scan_payloads(zf, infos, expert):
    """Hidden code/binaries inside assets, encrypted entries, native libs."""
    findings, natives, hidden = [], set(), []
    enc_blobs, checked = [], 0
    for info in infos:
        name = info.filename
        low = name.lower()
        if low.startswith("lib/") and low.endswith(".so"):
            parts = name.split("/")
            if len(parts) >= 3:
                natives.add(parts[1])
            continue
        if re.fullmatch(r"classes\d*\.dex", name) or info.is_dir():
            continue
        if info.flag_bits & 0x1:
            hidden.append({"name": name, "reason": "encrypted zip entry"})
            continue
        if checked >= MAX_MAGIC_CHECKS or info.file_size < 4:
            continue
        checked += 1
        try:
            with zf.open(info) as fh:
                head = fh.read(4)
                sample = fh.read(65532) if expert and info.file_size >= 32768 else b""
        except Exception:
            continue
        ext_ok = low.endswith(KNOWN_BINARY_EXT)
        if head == b"dex\n":
            hidden.append({"name": name, "reason": "DEX file outside classes*.dex"})
        elif head == b"\x7fELF":
            hidden.append({"name": name, "reason": "ELF executable outside lib/"})
        elif low.endswith((".apk", ".dex")) or (low.endswith(".jar") and head[:2] == b"PK"):
            hidden.append({"name": name, "reason": "embedded APK/JAR/DEX by extension"})
        elif expert and sample and not ext_ok and low.startswith(("assets/", "res/raw/")):
            ent = entropy(head + sample)
            if ent > 7.6:
                enc_blobs.append({"name": name, "entropy": round(ent, 2),
                                  "size": info.file_size})
    if hidden:
        findings.append(finding(
            "hidden_payload", "payload", "high", min(10, 5 * len(hidden)),
            f"{len(hidden)} embedded executable/encrypted payload(s) outside normal locations",
            [f"{h['name']} ({h['reason']})" for h in hidden[:10]]))
    if enc_blobs:
        findings.append(finding(
            "high_entropy_assets", "payload", "medium", min(6, 2 * len(enc_blobs)),
            f"{len(enc_blobs)} high-entropy asset(s): possibly encrypted or packed data",
            [f"{b['name']} (entropy {b['entropy']}, {b['size']} bytes)" for b in enc_blobs[:10]]))
    return findings, sorted(natives), hidden, enc_blobs


def compile_yara(yara_dir):
    if not yara_dir or not os.path.isdir(yara_dir):
        return [], "no yara dir"
    try:
        import yara
    except ImportError:
        return [], "yara module not installed"
    rules = []
    for root, _, files in os.walk(yara_dir):
        for fn in files:
            if fn.endswith((".yar", ".yara")):
                p = os.path.join(root, fn)
                try:
                    rules.append((fn, yara.compile(filepath=p)))
                except Exception as e:
                    print(f"[warn] yara compile {fn}: {e}", file=sys.stderr)
    return rules, None


def scan_dex(zf, infos, expert, yara_rules):
    present, api, short_idents = set(), {}, 0
    urls, ips, yara_hits = set(), set(), {}
    dex_info = [i for i in infos if re.fullmatch(r"classes\d*\.dex", i.filename)]
    total, truncated = 0, False
    for info in dex_info:
        if info.file_size > MAX_DEX_FILE or total + info.file_size > MAX_DEX_TOTAL:
            truncated = True
            continue
        total += info.file_size
        data = zf.read(info)
        for tok in ALL_TOKENS:
            if tok in data:
                present.add(tok)
        for m in API_RE.findall(data):
            api[m.decode("utf-8", "ignore")] = None
        if expert:
            short_idents += len(SHORT_IDENT_RE.findall(data))
            for m in URL_RE.findall(data):
                urls.add(m.decode("utf-8", "ignore"))
            for m in IP_RE.findall(data):
                s = m.decode()
                octs = s.split(".")
                if all(int(o) <= 255 for o in octs) and octs[0] not in ("0", "127", "255"):
                    ips.add(s)
            for name, rules in yara_rules:
                try:
                    for match in rules.match(data=data):
                        sev = str(match.meta.get("severity", "medium")).lower()
                        yara_hits[(name, match.rule)] = {
                            "file": name, "rule": match.rule, "severity": sev,
                            "description": match.meta.get("description", ""),
                            "in": info.filename}
                except Exception:
                    continue
        del data
    return {
        "present": present, "api": list(api), "short_idents": short_idents,
        "urls": sorted(urls), "ips": sorted(ips), "yara": list(yara_hits.values()),
        "dex_files": [i.filename for i in dex_info], "dex_bytes": total,
        "truncated": truncated,
    }


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------
def score_permissions(perms):
    short = {p.split(".")[-1] for p in perms}
    out = []
    for name, (pts, note) in PERMISSION_RULES.items():
        if name in short:
            sev = "high" if pts >= 5 else "medium" if pts >= 3 else "low"
            out.append(finding(f"perm_{name.lower()}", "permissions", sev, pts,
                               note, [name]))
    for needed, pts, fid, desc in PERMISSION_COMBOS:
        if all(n in short for n in needed):
            out.append(finding(fid, "permissions", "high", pts, desc, list(needed)))
    return out


def score_indicators(present):
    out = []
    for ind in INDICATORS:
        if not all(t in present for t in ind.get("all", [])):
            continue
        matched = []
        if ind.get("any"):
            matched = [t for t in ind["any"] if t in present]
            if not matched:
                continue
        if ind.get("min_of"):
            need, toks = ind["min_of"]
            matched = [t for t in toks if t in present]
            if len(matched) < need:
                continue
        ev = [pretty_token(t) for t in (ind.get("all", []) + matched)]
        out.append(finding(ind["id"], ind["cat"], ind["sev"], ind["pts"],
                           ind["desc"], ev))
    return out


def classify_urls(urls):
    benign, other, suspicious, ip_urls = [], [], [], []
    for u in urls:
        try:
            host = (urlparse(u).hostname or "").lower()
        except ValueError:
            continue
        if not host:
            continue
        if host.endswith(".onion"):
            suspicious.append(u)
        elif IP_RE.fullmatch(host.encode()):
            ip_urls.append(u)
        elif any(host == s or host.endswith("." + s) for s in SUSPICIOUS_HOST_SUFFIXES):
            suspicious.append(u)
        elif any(host == s or host.endswith("." + s) for s in BENIGN_HOST_SUFFIXES):
            benign.append(u)
        else:
            other.append(u)
    return benign, other, suspicious, ip_urls


def score_network(urls):
    benign, other, suspicious, ip_urls = classify_urls(urls)
    out = []
    if suspicious:
        out.append(finding("net_suspicious_hosts", "network", "high",
                           min(9, 3 * len(suspicious)),
                           "URLs to channels often used for C2 / exfiltration / short links / onion",
                           suspicious[:10]))
    if ip_urls:
        out.append(finding("net_ip_urls", "network", "medium",
                           min(6, 3 * len(ip_urls)),
                           "URLs that use raw IP addresses instead of domains",
                           ip_urls[:10]))
    return out, {"external": other[:100], "suspicious": suspicious[:50],
                 "ip_urls": ip_urls[:50], "benign_count": len(benign),
                 "external_count": len(other)}


def score_certificate(cert):
    out = []
    if cert.get("signed") is False:
        out.append(finding("cert_unsigned", "certificate", "medium", 3,
                           "APK is not signed"))
    for c in cert.get("certificates", []):
        if c.get("debug_cert"):
            out.append(finding("cert_debug", "certificate", "low", 2,
                               "Signed with the Android debug certificate",
                               [c["subject"]]))
    if cert.get("signed") and cert.get("v1") and not cert.get("v2") and not cert.get("v3"):
        out.append(finding("cert_v1_only", "certificate", "info", 0,
                           "Only legacy v1 (JAR) signature present"))
    return out


def score_yara(hits):
    pts_by = {"high": 8, "medium": 4, "low": 1}
    return [finding(f"yara_{h['rule']}", "yara", h["severity"],
                    pts_by.get(h["severity"], 4),
                    f"YARA rule {h['rule']} ({h['file']}) matched in {h['in']}",
                    [h["description"]] if h["description"] else [])
            for h in hits]


def aggregate(findings):
    by_cat = {}
    for f in findings:
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + f["points"]
    capped = {c: min(CATEGORY_CAPS.get(c, 10), p) for c, p in by_cat.items()}
    raw = sum(capped.values())
    return min(100.0, raw * 2.0), raw, by_cat, capped


def verdict_for(risk):
    if risk >= 80:
        return "HIGHLY_MALICIOUS"
    if risk >= 60:
        return "MALICIOUS"
    if risk >= 40:
        return "SUSPICIOUS"
    if risk >= 20:
        return "LOW_RISK"
    return "CLEAN"


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------
def build_features_text(perms, present_tokens, api_classes):
    short = [p.replace("android.permission.", "") for p in perms]
    hints = [pretty_token(t) for t in sorted(present_tokens)]
    return " ".join(short + hints + api_classes)


def model_score(text):
    res = {"available": False, "malware_probability": None,
           "labels": None, "error": None}
    if not text.strip():
        res["error"] = "no features extracted"
        return res
    try:
        import torch
        from transformers import AutoTokenizer, AutoModelForSequenceClassification
        torch.set_num_threads(max(1, os.cpu_count() or 1))
        t = time.time()
        try:
            tok = AutoTokenizer.from_pretrained(MODEL_NAME, local_files_only=True)
            mdl = AutoModelForSequenceClassification.from_pretrained(
                MODEL_NAME, local_files_only=True)
        except Exception:
            print("[info] model not cached, downloading once...", file=sys.stderr)
            tok = AutoTokenizer.from_pretrained(MODEL_NAME)
            mdl = AutoModelForSequenceClassification.from_pretrained(MODEL_NAME)
        mdl.eval()
        tlog("model load", t)

        id2label = getattr(mdl.config, "id2label", {}) or {}
        mal_idx = 1
        for i, label in id2label.items():
            low = str(label).lower()
            if "malware" in low or "malicious" in low:
                mal_idx = int(i)
        t = time.time()
        inputs = tok(text, return_tensors="pt", truncation=True, max_length=MAX_TOKENS)
        with torch.inference_mode():
            probs = torch.softmax(mdl(**inputs).logits, dim=1)
        res.update(available=True,
                   malware_probability=round(float(probs[0][mal_idx]) * 100, 2),
                   labels={str(k): str(v) for k, v in id2label.items()})
        tlog("inference", t)
    except Exception as e:
        res["error"] = f"{type(e).__name__}: {e}"
        print(f"[warn] model failed: {res['error']}", file=sys.stderr)
    return res


def combine(heur, model):
    m = model.get("malware_probability")
    if m is None:
        return heur, "limited: heuristics only (model unavailable)"
    risk = 0.5 * m + 0.5 * heur
    diff = abs(m - heur)
    if diff <= 25:
        conf = "high" if (risk < 20 or risk >= 60) else "medium"
    else:
        conf = "low: model and heuristics disagree, review manually"
    return round(risk, 2), conf


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------
def cache_path(sha256, mode, use_model, yara_dir):
    d = os.environ.get("THREADBOX_CACHE_DIR")
    if not d:
        return None
    os.makedirs(d, exist_ok=True)
    key = f"{sha256}.{mode}.v{WORKER_VERSION}.m{int(use_model)}.y{int(bool(yara_dir))}.json"
    return os.path.join(d, key)


# ---------------------------------------------------------------------------
# Main analysis
# ---------------------------------------------------------------------------
def analyze(apk_path, mode, use_model, yara_dir, use_cache):
    t_all = time.time()
    expert = mode == "expert"
    timings = {}

    t = time.time()
    hashes = file_hashes(apk_path)
    timings["hash"] = round(time.time() - t, 2)

    cpath = cache_path(hashes["sha256"], mode, use_model, yara_dir) if use_cache else None
    if cpath and os.path.exists(cpath):
        try:
            with open(cpath) as f:
                cached = json.load(f)
            cached["cached"] = True
            return cached
        except Exception:
            pass

    zf, infos = open_apk_zip(apk_path)

    t = time.time()
    perms, manifest, cert = [], {}, {}
    try:
        apk = load_apk(apk_path)
        perms = get_permissions(apk)
        if expert:
            manifest = manifest_info(apk)
            cert = certificate_info(apk)
    except Exception as e:
        print(f"[warn] androguard APK parse failed: {e}", file=sys.stderr)
        manifest = {"error": f"manifest parse failed: {e}"}
    timings["manifest"] = round(time.time() - t, 2)

    t = time.time()
    yara_rules, yara_err = ([], None)
    if expert:
        yara_rules, yara_err = compile_yara(yara_dir)
    scan = scan_dex(zf, infos, expert, yara_rules)
    timings["dex_scan"] = round(time.time() - t, 2)

    t = time.time()
    pay_findings, natives, hidden, enc_blobs = scan_payloads(zf, infos, expert)
    zf.close()
    timings["payload_scan"] = round(time.time() - t, 2)

    findings = []
    findings += score_permissions(perms)
    findings += score_indicators(scan["present"])
    findings += pay_findings
    net_info = {}
    if expert:
        net_f, net_info = score_network(scan["urls"])
        findings += net_f
        findings += score_certificate(cert)
        findings += score_yara(scan["yara"])
        if manifest.get("debuggable"):
            findings.append(finding("debuggable", "manifest", "low", 1,
                                    "Application is marked debuggable"))
        if scan["short_idents"] >= 200:
            findings.append(finding("obfuscated_names", "manifest", "info", 0,
                                    "Heavy identifier shortening (R8/ProGuard or obfuscator)",
                                    [f"{scan['short_idents']} short class references"]))
    if scan["truncated"]:
        findings.append(finding("dex_truncated", "manifest", "info", 0,
                                "Some DEX files skipped (size limits); results may be incomplete"))
    if not scan["dex_files"]:
        findings.append(finding("no_dex", "manifest", "info", 0,
                                "No classes*.dex found (native-only or unusual package)"))

    findings.sort(key=lambda f: (-f["points"], f["id"]))
    heur, raw_pts, by_cat_raw, by_cat_capped = aggregate(findings)

    if use_model:
        t = time.time()
        text = build_features_text(perms, scan["present"], scan["api"])
        model = model_score(text)
        timings["model"] = round(time.time() - t, 2)
    else:
        model = {"available": False, "malware_probability": None, "labels": None,
                 "error": "disabled"}

    risk, confidence = combine(heur, model)
    if any(h["severity"] == "high" for h in scan["yara"]):
        risk = max(risk, 70.0)
    verdict = verdict_for(risk)
    result_label = ("Malware" if verdict in ("MALICIOUS", "HIGHLY_MALICIOUS")
                    else "Suspicious" if verdict == "SUSPICIOUS" else "Benign")

    timings["total"] = round(time.time() - t_all, 2)
    report = {
        "worker_version": WORKER_VERSION,
        "mode": mode,
        "cached": False,
        "file": {"size": os.path.getsize(apk_path), **hashes},
        # backwards-compatible fields used by the existing android_report.html
        "result": result_label,
        "probability": risk,
        "permissions": perms,
        "api_calls": scan["api"][:20],
        "total_permissions": len(perms),
        "total_api_calls": len(scan["api"]),
        # new fields
        "risk_score": risk,
        "verdict": verdict,
        "confidence": confidence,
        "model": model,
        "heuristic": {"score": heur, "raw_points": raw_pts,
                      "by_category": by_cat_capped, "uncapped": by_cat_raw},
        "findings": findings,
        "explanation": [f"{f['description']} (+{f['points']})"
                        for f in findings if f["points"] > 0][:6],
        "dex": {"files": scan["dex_files"], "bytes": scan["dex_bytes"],
                "truncated": scan["truncated"],
                "short_identifier_refs": scan["short_idents"]},
        "native_abis": natives,
        "payloads": {"hidden": hidden, "high_entropy": enc_blobs},
        "timings": timings,
    }
    if expert:
        report.update({
            "manifest": manifest, "certificate": cert,
            "iocs": {"ips": scan["ips"][:50], **net_info},
            "yara": {"hits": scan["yara"], "rules_loaded": len(yara_rules),
                     "note": yara_err},
        })

    if cpath:
        try:
            with open(cpath, "w") as f:
                json.dump(report, f, default=str)
        except Exception:
            pass
    return report


def main():
    real_stdout = sys.stdout
    sys.stdout = sys.stderr  # keep stdout clean for the JSON line

    def emit(obj, code=0):
        real_stdout.write(json.dumps(obj, default=str) + "\n")
        real_stdout.flush()
        sys.exit(code)

    ap = argparse.ArgumentParser()
    ap.add_argument("apk")
    ap.add_argument("--mode", choices=("fast", "expert"), default="fast")
    ap.add_argument("--no-model", action="store_true")
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--yara-dir", default=os.environ.get("THREADBOX_YARA_DIR"))
    try:
        args = ap.parse_args()
    except SystemExit:
        emit({"error": "invalid arguments"}, 1)

    if not os.path.isfile(args.apk):
        emit({"error": f"file not found: {args.apk}"}, 1)

    try:
        report = analyze(args.apk, args.mode, not args.no_model,
                         args.yara_dir, not args.no_cache)
        emit(report, 0)
    except zipfile.BadZipFile:
        emit({"error": "not a valid APK (corrupt or not a zip archive)"}, 2)
    except MemoryError:
        emit({"error": "APK too large - analyzer ran out of memory."}, 3)
    except ValueError as e:
        emit({"error": str(e)}, 2)
    except Exception as e:
        emit({"error": str(e), "traceback": traceback.format_exc()}, 4)


if __name__ == "__main__":
    main()
