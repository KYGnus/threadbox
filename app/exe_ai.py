"""
AI-assisted analysis of Windows PE executables (exe/dll/sys).

Pipeline:  LIEF static features -> fixed-length vector -> ML model (joblib)
           + explainable heuristic indicators (always returned, also used as
           fallback when no trained model is present).

Train a model offline (LightGBM / sklearn) on EMBER-2018 or your own labelled
corpus using FEATURE_ORDER below, then:  joblib.dump(model, MODEL_PATH)
The model is loaded lazily, once per worker process.
"""
import math, os, re, hashlib
from functools import lru_cache

MODEL_PATH = os.environ.get("EXE_MODEL_PATH", "models/pe_classifier.joblib")

SUSPICIOUS_IMPORTS = {
    "injection": {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                  "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "NtWriteVirtualMemory"},
    "evasion":   {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                  "GetTickCount", "OutputDebugStringA"},
    "persistence": {"RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW"},
    "network":   {"InternetOpenUrlA", "URLDownloadToFileA", "URLDownloadToFileW", "WSAStartup",
                  "InternetReadFile", "HttpSendRequestA"},
    "crypto":    {"CryptEncrypt", "CryptAcquireContextA", "BCryptEncrypt"},
    "keylog":    {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState"},
}
_ALL_SUSP = {n: cat for cat, s in SUSPICIOUS_IMPORTS.items() for n in s}
_URL = re.compile(rb"https?://[\x21-\x7e]{4,200}")
_IP = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")

FEATURE_ORDER = [
    "size", "n_sections", "max_sec_entropy", "mean_sec_entropy", "n_high_entropy_sections",
    "n_imports", "n_susp_imports", "n_susp_categories", "has_signature", "overlay_ratio",
    "n_urls", "n_ips", "writable_exec_sections", "entrypoint_outside_text", "file_entropy",
]


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def extract_features(path: str):
    import lief
    raw = open(path, "rb").read()
    pe = lief.parse(path)
    if pe is None or not isinstance(pe, lief.PE.Binary):
        raise ValueError("Not a valid PE file")

    ent = [s.entropy for s in pe.sections]
    imports, hits = [], {}
    for lib in pe.imports:
        for e in lib.entries:
            name = getattr(e, "name", "") or ""
            imports.append(name)
            if name in _ALL_SUSP:
                hits.setdefault(_ALL_SUSP[name], []).append(name)

    rwx = 0
    for s in pe.sections:
        ch = {str(c) for c in s.characteristics_lists}
        if any("MEM_WRITE" in c for c in ch) and any("MEM_EXECUTE" in c for c in ch):
            rwx += 1

    ep_sec = None
    try:
        ep_sec = pe.section_from_rva(pe.optional_header.addressof_entrypoint)
    except Exception:
        pass

    overlay = len(getattr(pe, "overlay", b"") or b"")
    feats = {
        "size": len(raw), "n_sections": len(ent),
        "max_sec_entropy": max(ent, default=0), "mean_sec_entropy": sum(ent) / len(ent) if ent else 0,
        "n_high_entropy_sections": sum(e > 7.0 for e in ent),
        "n_imports": len(imports), "n_susp_imports": sum(len(v) for v in hits.values()),
        "n_susp_categories": len(hits),
        "has_signature": int(bool(getattr(pe, "has_signatures", False))),
        "overlay_ratio": overlay / len(raw) if raw else 0,
        "n_urls": len(_URL.findall(raw)), "n_ips": len(_IP.findall(raw)),
        "writable_exec_sections": rwx,
        "entrypoint_outside_text": int(ep_sec is not None and ep_sec.name.strip("\x00") != ".text"),
        "file_entropy": _entropy(raw[:4_000_000]),
    }
    meta = {"sha256": hashlib.sha256(raw).hexdigest(), "suspicious_imports": hits,
            "sections": [{"name": s.name, "entropy": round(s.entropy, 2), "size": s.size} for s in pe.sections]}
    return feats, meta


def _indicators(f, meta):
    ind = []
    if f["n_high_entropy_sections"]:  ind.append(("Packed/encrypted section (entropy > 7)", 20))
    if f["writable_exec_sections"]:   ind.append(("Section both writable and executable", 15))
    if f["entrypoint_outside_text"]:  ind.append(("Entry point outside .text", 10))
    if f["n_imports"] < 5:            ind.append(("Almost no imports (likely packed / dynamic resolution)", 15))
    if "injection" in meta["suspicious_imports"]: ind.append(("Process-injection APIs imported", 25))
    if "evasion" in meta["suspicious_imports"]:   ind.append(("Anti-debugging APIs imported", 10))
    if "keylog" in meta["suspicious_imports"]:    ind.append(("Keyboard hooking APIs imported", 15))
    if f["overlay_ratio"] > 0.3:      ind.append(("Large overlay (appended payload)", 10))
    if f["has_signature"]:            ind.append(("Valid-format Authenticode signature present (reduces risk)", -20))
    return ind


@lru_cache(maxsize=1)
def _load_model():
    try:
        import joblib
        return joblib.load(MODEL_PATH)
    except Exception:
        return None


def analyze_executable(path: str) -> dict:
    feats, meta = extract_features(path)
    ind = _indicators(feats, meta)
    heuristic = max(0, min(100, sum(p for _, p in ind)))

    model, ml_prob = _load_model(), None
    if model is not None:
        vec = [[float(feats[k]) for k in FEATURE_ORDER]]
        ml_prob = float(model.predict_proba(vec)[0][1])

    # ensemble: trust the model when available, keep heuristics as a safety net
    score = round(0.7 * ml_prob * 100 + 0.3 * heuristic) if ml_prob is not None else heuristic
    verdict = ("MALICIOUS" if score >= 70 else "SUSPICIOUS" if score >= 40 else "LIKELY_BENIGN")
    return {"verdict": verdict, "score": score, "ml_probability": ml_prob,
            "model_loaded": model is not None, "heuristic_score": heuristic,
            "indicators": [{"text": t, "points": p} for t, p in ind],
            "features": feats, **meta}
