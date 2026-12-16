"""
Background job layer (Celery + Redis) and REST blueprint.
Heavy work (YARA, ClamAV, PCAP, ML) runs in workers, never in web threads,
so many users can submit at the same time without blocking each other.

Run:  celery -A jobs.celery worker -c 4 --max-tasks-per-child 50
"""
import os, uuid, stat
from celery import Celery
from flask import Blueprint, request, jsonify, current_app
from flask_login import login_required
from werkzeug.utils import secure_filename

REDIS = os.environ.get("REDIS_URL", "redis://redis:6379/0")
QUARANTINE = os.environ.get("QUARANTINE_DIR", "/var/lib/threadbox/quarantine")
os.makedirs(QUARANTINE, exist_ok=True)

celery = Celery("threadbox", broker=REDIS, backend=REDIS)
celery.conf.update(task_time_limit=900, task_soft_time_limit=840, result_expires=86400,
                   task_acks_late=True, worker_prefetch_multiplier=1)

KINDS = {  # kind -> allowed extensions
    "pcap": {"pcap", "pcapng"},
    "exe":  {"exe", "dll", "sys"},
    "file": {"exe", "dll", "doc", "docx", "xls", "xlsx", "pdf", "zip", "js", "ps1", "vbs", "apk", "bin", "elf"},
}


def _cleanup(path):
    try: os.remove(path)
    except OSError: pass


@celery.task(name="analyze_pcap")
def t_pcap(path):
    from pcap_engine import analyze_pcap
    try: return analyze_pcap(path)
    finally: _cleanup(path)


@celery.task(name="analyze_exe")
def t_exe(path):
    from exe_ai import analyze_executable
    try: return analyze_executable(path)
    finally: _cleanup(path)


@celery.task(name="scan_file")
def t_file(path):
    # reuse your ComprehensiveFileScanner (move it to its own module, no Flask imports)
    from scanners import ComprehensiveFileScanner
    try: return ComprehensiveFileScanner().scan_file(path)
    finally: _cleanup(path)


TASKS = {"pcap": t_pcap, "exe": t_exe, "file": t_file}
bp = Blueprint("api_v2", __name__, url_prefix="/api/v2")


@bp.post("/jobs/<kind>")
@login_required
def submit(kind):
    if kind not in KINDS:
        return jsonify(error="unknown job kind"), 404
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify(error="no file"), 400
    ext = f.filename.rsplit(".", 1)[-1].lower() if "." in f.filename else ""
    if ext not in KINDS[kind]:
        return jsonify(error=f"extension not allowed for {kind}"), 400
    # random name, NO extension -> can never be launched by the OS; mode 0600
    path = os.path.join(QUARANTINE, uuid.uuid4().hex)
    f.save(path)
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    job = TASKS[kind].delay(path)
    return jsonify(job_id=job.id, original=secure_filename(f.filename)), 202


@bp.get("/jobs/<job_id>")
@login_required
def status(job_id):
    r = celery.AsyncResult(job_id)
    if r.state == "SUCCESS":
        return jsonify(state=r.state, result=r.result)
    if r.state == "FAILURE":
        return jsonify(state=r.state, error="analysis failed"), 500
    return jsonify(state=r.state)
