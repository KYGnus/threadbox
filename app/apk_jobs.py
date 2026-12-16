"""
apk_jobs.py - asynchronous APK analysis service for threadBOX.

Register in main.py (after `app = Flask(...)` and ensure_directories()):

    import apk_jobs
    apk_jobs.init_apk_jobs(
        app,
        upload_dir=os.path.join(UPLOADS, 'apk_queue'),
        reports_dir=os.path.join(config.MAINDIR, 'apk_reports'),
        worker_path=APK_WORKER,
        yara_dir=YARA_RULES_DIR,                       # optional
        cache_dir=os.path.join(config.MAINDIR, 'apk_cache'),  # optional
        max_workers=2,
    )

Routes added (all require login):
    GET  /apk-expert                 UI
    POST /api/apk/submit             multipart: apkfile, mode=fast|expert, use_model=1|0
    GET  /api/apk/status/<job_id>
    GET  /api/apk/report/<job_id>    add ?download=1 for a file download
    GET  /api/apk/jobs               recent jobs
"""

import os
import re
import sys
import json
import time
import uuid
import threading
import subprocess
from concurrent.futures import ThreadPoolExecutor

from flask import Blueprint, request, jsonify, render_template, send_file, current_app
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename

apk_bp = Blueprint("apk_jobs", __name__)

# Per-mode hard limits for the worker subprocess (seconds)
TIMEOUTS = {"fast": 180, "expert": 600}
JOB_MEMORY_TTL = 24 * 3600          # keep job records in memory for 24 h
REPORT_RETENTION_DAYS = 30          # delete old report files

_cfg = {}
_jobs = {}
_lock = threading.Lock()
_executor = None
_ID_RE = re.compile(r"[0-9a-f]{32}")


def init_apk_jobs(app, upload_dir, reports_dir, worker_path,
                  yara_dir=None, cache_dir=None, max_workers=2):
    global _executor
    for d in (upload_dir, reports_dir, cache_dir):
        if d:
            os.makedirs(d, exist_ok=True)
    _cfg.update(upload_dir=upload_dir, reports_dir=reports_dir,
                worker=worker_path, yara_dir=yara_dir, cache_dir=cache_dir)
    # The model is memory hungry: keep concurrency low.
    _executor = ThreadPoolExecutor(max_workers=max_workers,
                                   thread_name_prefix="apk-job")
    app.register_blueprint(apk_bp)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _audit(event, **fields):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": event, **fields}
    try:
        with open(os.path.join(_cfg["reports_dir"], "audit.log"), "a") as f:
            f.write(json.dumps(rec, default=str) + "\n")
    except Exception:
        pass


def _report_path(job_id):
    return os.path.join(_cfg["reports_dir"], f"{job_id}.json")


def _prune():
    now = time.time()
    with _lock:
        for jid in [j for j, v in _jobs.items()
                    if now - v["created"] > JOB_MEMORY_TTL and v["status"] in ("done", "error")]:
            del _jobs[jid]
    cutoff = now - REPORT_RETENTION_DAYS * 86400
    try:
        for fn in os.listdir(_cfg["reports_dir"]):
            p = os.path.join(_cfg["reports_dir"], fn)
            if fn.endswith(".json") and os.path.getmtime(p) < cutoff:
                os.remove(p)
    except Exception:
        pass


def _public(job):
    return {k: job.get(k) for k in
            ("id", "filename", "mode", "use_model", "status", "error",
             "created", "started", "finished", "verdict", "risk_score")}


def _run_job(job_id):
    with _lock:
        job = _jobs[job_id]
        job["status"] = "running"
        job["started"] = time.time()

    cmd = [sys.executable, _cfg["worker"], job["path"], "--mode", job["mode"]]
    if not job["use_model"]:
        cmd.append("--no-model")
    if _cfg.get("yara_dir"):
        cmd += ["--yara-dir", _cfg["yara_dir"]]
    env = {**os.environ, "PYTHONUNBUFFERED": "1", "TOKENIZERS_PARALLELISM": "false"}
    if _cfg.get("cache_dir"):
        env["THREADBOX_CACHE_DIR"] = _cfg["cache_dir"]

    data, err, log_tail = None, None, ""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=TIMEOUTS[job["mode"]], env=env)
        log_tail = (proc.stderr or "")[-2000:]
        lines = [l for l in (proc.stdout or "").splitlines() if l.strip()]
        if not lines:
            err = log_tail.strip() or f"worker exited with code {proc.returncode}"
        else:
            try:
                data = json.loads(lines[-1])
            except ValueError:
                err = "worker returned invalid JSON"
            else:
                if proc.returncode != 0 or data.get("error"):
                    err = data.get("error") or "analysis failed"
                    data = None
    except subprocess.TimeoutExpired:
        err = f"analysis timed out after {TIMEOUTS[job['mode']]}s"
    except Exception as e:
        err = f"failed to launch worker: {e}"
    finally:
        try:
            os.remove(job["path"])
        except Exception:
            pass

    with _lock:
        job["finished"] = time.time()
        if err:
            job["status"], job["error"] = "error", err
        else:
            job["status"] = "done"
            job["verdict"] = data.get("verdict")
            job["risk_score"] = data.get("risk_score")
    if data is not None:
        data["job"] = {"id": job_id, "filename": job["filename"],
                       "submitted_by": job["user"], "submitted_at": job["created"],
                       "duration_s": round(job["finished"] - job["started"], 2),
                       "worker_log": log_tail}
        try:
            with open(_report_path(job_id), "w") as f:
                json.dump(data, f, default=str)
        except Exception as e:
            with _lock:
                job["status"], job["error"] = "error", f"could not store report: {e}"
    _audit("job_finished", job=job_id, user=job["user"], file=job["filename"],
           mode=job["mode"], status=job["status"], error=err,
           sha256=(data or {}).get("file", {}).get("sha256"),
           verdict=job.get("verdict"), risk=job.get("risk_score"))


# ---------------------------------------------------------------------------
# routes
# ---------------------------------------------------------------------------
@apk_bp.route("/apk-expert")
@login_required
def apk_expert_page():
    return render_template("apk_expert.html")


@apk_bp.route("/api/apk/submit", methods=["POST"])
@login_required
def submit():
    f = request.files.get("apkfile")
    if not f or not f.filename:
        return jsonify(error="No file uploaded"), 400
    if not f.filename.lower().endswith(".apk"):
        return jsonify(error="Only .apk files are accepted"), 400
    mode = request.form.get("mode", "fast")
    if mode not in TIMEOUTS:
        return jsonify(error="Invalid mode"), 400
    use_model = request.form.get("use_model", "1") != "0"

    head = f.read(4)
    f.seek(0)
    if head != b"PK\x03\x04":
        return jsonify(error="File is not a valid APK (bad zip header)"), 400

    _prune()
    job_id = uuid.uuid4().hex
    # never trust the client's file name for the path on disk
    path = os.path.join(_cfg["upload_dir"], f"{job_id}.apk")
    try:
        f.save(path)
    except Exception as e:
        return jsonify(error=f"Could not store upload: {e}"), 500

    job = {"id": job_id, "filename": secure_filename(f.filename) or "sample.apk",
           "mode": mode, "use_model": use_model, "status": "queued",
           "created": time.time(), "started": None, "finished": None,
           "error": None, "path": path,
           "user": getattr(current_user, "username", "unknown")}
    with _lock:
        _jobs[job_id] = job
    _audit("job_submitted", job=job_id, user=job["user"], file=job["filename"],
           mode=mode, size=os.path.getsize(path))
    _executor.submit(_run_job, job_id)
    return jsonify(job_id=job_id, status="queued")


def _valid_id(job_id):
    return bool(_ID_RE.fullmatch(job_id))


@apk_bp.route("/api/apk/status/<job_id>")
@login_required
def status(job_id):
    if not _valid_id(job_id):
        return jsonify(error="Invalid job id"), 400
    with _lock:
        job = _jobs.get(job_id)
        if job:
            return jsonify(_public(job))
    if os.path.exists(_report_path(job_id)):
        return jsonify(id=job_id, status="done")
    return jsonify(error="Unknown job"), 404


@apk_bp.route("/api/apk/report/<job_id>")
@login_required
def report(job_id):
    if not _valid_id(job_id):
        return jsonify(error="Invalid job id"), 400
    p = _report_path(job_id)
    if not os.path.exists(p):
        return jsonify(error="Report not available"), 404
    if request.args.get("download"):
        return send_file(p, as_attachment=True,
                         download_name=f"apk_report_{job_id[:8]}.json",
                         mimetype="application/json")
    return send_file(p, mimetype="application/json")


@apk_bp.route("/api/apk/jobs")
@login_required
def jobs():
    with _lock:
        recent = sorted(_jobs.values(), key=lambda j: j["created"], reverse=True)[:20]
        return jsonify([_public(j) for j in recent])
