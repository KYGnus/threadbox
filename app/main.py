from flask import Flask, render_template, request, Response, redirect, url_for, flash, jsonify, send_file, session
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
import platform
import subprocess
import socket
from datetime import datetime
import paramiko
import ipaddress
import concurrent.futures
from werkzeug.security import generate_password_hash, check_password_hash
from concurrent.futures import ThreadPoolExecutor
import concurrent
import json
import time
import networkx as nx
import matplotlib.pyplot as plt
from io import BytesIO
import base64
import os
import re
import sys                      # <-- ADDED
import psutil
import config
import yara
import hashlib
import magic
from collections import defaultdict
import pandas as pd
from werkzeug.utils import secure_filename
import uuid
from modules import pcap
import shlex
from concurrent.futures import as_completed, ThreadPoolExecutor
from urllib.parse import unquote
import threading
from malware_scanner import MalwareAnalyzer, scan_directory
import pyshark
import numpy as np
from collections import Counter
import matplotlib
matplotlib.use('Agg')
import io
import shutil
from collections import Counter
from scapy.all import *
from scapy.layers.http import HTTPRequest
import pymysql
import apk_jobs                 # <-- kept only once
from db_manager import DatabaseManager, get_db_manager
import warnings
warnings.filterwarnings("ignore")

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = config.SECRET_KEY
app.config['UPLOAD_FOLDER'] = config.UPLOAD_FOLDER

# --- IMPORTANT: module-level upload limits (apply under all runners) ---
app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024          # 500 MB
app.config['MAX_FORM_MEMORY_SIZE'] = 500 * 1024 * 1024        # 500 MB
app.config['MAX_FORM_PARTS'] = 1000
app.config['MAX_FORM_PART_SIZE'] = 500 * 1024 * 1024

# Flask-Login
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

ADMIN_USERNAME = config.USERNAME
ADMIN_PASSWORD_HASH = generate_password_hash(f'{config.PASSWORD}')

ALLOWED_EXTENSIONS = {
    'txt', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'md', 'csv',
    'conf', 'config', 'ini', 'cfg', 'yaml', 'yml', 'toml', 'json', 'xml',
    'exe', 'dll', 'sys', 'scr', 'com', 'bat', 'cmd', 'ps1', 'vbs', 'js',
    'msi', 'msp', 'msm', 'cab', 'inf', 'ini',
    'zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz', 'z', 'tgz', 'tbz2',
    'apk', 'ipa', 'xapk', 'aab',
    'jpg', 'jpeg', 'png', 'gif', 'bmp', 'tiff', 'webp', 'heic', 'jfif',
    'svg', 'ico', 'raw',
    'pcap', 'pcapng', 'cap',
    'html', 'css', 'php', 'asp', 'aspx', 'jsp', 'py', 'rb', 'pl', 'sh',
    'cgi', 'htaccess', 'htpasswd',
    'c', 'cpp', 'h', 'hpp', 'java', 'class', 'jar', 'go', 'rs', 'swift',
    'kt', 'dart', 'ts', 'jsx', 'tsx',
    'elf', 'bin', 'deb', 'rpm', 'iso', 'img', 'vhd', 'vmdk', 'qcow2',
    'odt', 'ods', 'odp', 'odg', 'rtf',
    'log', 'tmp', 'bak', 'backup', 'sql', 'db', 'sqlite',
}


def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


MAX_FILE_SIZE = 500 * 1024 * 1024  # 500 MB


# ---------------------------------------------------------------------------
# Directory setup — MUST run before apk_jobs.init_apk_jobs()
# ---------------------------------------------------------------------------
threadboxApp = os.path.join(config.MAINDIR)
os.makedirs(threadboxApp, exist_ok=True)

SCAN_RESULTS_FOLDER = os.path.join(config.SCAN_RESULTS)
os.makedirs(SCAN_RESULTS_FOLDER, exist_ok=True)

UPLOADS = os.path.join(config.UPLOADDIR)
os.makedirs(UPLOADS, exist_ok=True)

IOC_RULES_DIR = os.path.join(config.IOC_RULES)
os.makedirs(IOC_RULES_DIR, exist_ok=True)

YARA_RULES_DIR = os.path.join(config.YARA_RULES_DIR)
os.makedirs(YARA_RULES_DIR, exist_ok=True)

MALDET_TEMP_DIR = os.path.join(config.MALDET)
os.makedirs(MALDET_TEMP_DIR, exist_ok=True)


def ensure_directories():
    directories = [
        app.config['UPLOAD_FOLDER'],
        SCAN_RESULTS_FOLDER,
        UPLOADS,
        IOC_RULES_DIR,
        YARA_RULES_DIR,
        MALDET_TEMP_DIR,
        os.path.join(config.MAINDIR, 'cfg_analysis'),
    ]
    for directory in directories:
        try:
            os.makedirs(directory, exist_ok=True)
            os.chmod(directory, 0o775)
        except Exception as e:
            print(f"Error creating directory {directory}: {e}")


ensure_directories()


# ---------------------------------------------------------------------------
# APK analysis — worker path + job queue init (AFTER UPLOADS/YARA_RULES_DIR)
# ---------------------------------------------------------------------------
APK_WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'apk_worker.py')
APK_ANALYSIS_TIMEOUT = 180  # seconds

apk_jobs.init_apk_jobs(
    app,
    upload_dir=os.path.join(UPLOADS, 'apk_queue'),
    reports_dir=os.path.join(config.MAINDIR, 'apk_reports'),
    worker_path=APK_WORKER,
    yara_dir=YARA_RULES_DIR,
    cache_dir=os.path.join(config.MAINDIR, 'apk_cache'),
    max_workers=2,
)


def get_lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('10.255.255.255', 1))
        IP = s.getsockname()[0]
    except Exception:
        IP = '127.0.0.1'
    finally:
        s.close()
    return IP


def get_os():
    return platform.system()


class User(UserMixin):
    def __init__(self, user_id, username, full_name, access_token=''):
        self.id = user_id
        self.username = username
        self.full_name = full_name
        self.access_token = access_token


@login_manager.user_loader
def load_user(user_id):
    if str(user_id) == '1':
        return User(
            user_id=1,
            username=config.USERNAME,
            full_name=getattr(config, 'FULL_NAME', config.USERNAME),
            access_token=''
        )
    return None


def check_db_connection():
    try:
        db = get_db_manager()
        db.execute_query("SELECT 1")
        return True
    except Exception as e:
        app.logger.error(f"Database connection error: {e}")
        return False


def analyze_apk_isolated(apk_path):
    """
    Run Androguard + model prediction in a subprocess so that
    MemoryError / OOM kills cannot take down the Flask process.
    Returns a dict with keys:
      result, probability, permissions, api_calls,
      total_permissions, total_api_calls   OR   error
    """
    try:
        proc = subprocess.run(
            [sys.executable, APK_WORKER, apk_path],
            capture_output=True,
            text=True,
            timeout=APK_ANALYSIS_TIMEOUT,
            env={**os.environ, 'PYTHONUNBUFFERED': '1'},
        )
    except subprocess.TimeoutExpired:
        return {'error': f'APK analysis timed out after {APK_ANALYSIS_TIMEOUT}s'}
    except Exception as e:
        return {'error': f'Failed to launch analyzer: {e}'}

    stdout = (proc.stdout or '').strip()
    stderr = (proc.stderr or '').strip()

    if not stdout:
        return {'error': stderr or f'Analyzer exited with code {proc.returncode}'}

    try:
        data = json.loads(stdout.splitlines()[-1])
    except Exception:
        return {'error': f'Analyzer returned invalid JSON: {stdout[:500]}'}

    if proc.returncode != 0:
        return {'error': data.get('error', stderr) or 'APK analysis failed'}

    return data


# ---------------------------------------------------------------------------
# PCAP analyzer (unchanged)
# ---------------------------------------------------------------------------
class EnhancedPCAPAnalyzer:
    def __init__(self, pcap_path):
        self.pcap_path = pcap_path
        self.capture = None
        self.results = {
            'basic_stats': {},
            'protocols': {},
            'top_talkers': {},
            'anomalies': {},
            'security_indicators': {},
            'traffic_patterns': {},
            'geographical_info': {},
            'timeline': [],
            'visualizations': {},
        }

    def _convert_to_python_types(self, obj):
        if isinstance(obj, (np.integer, np.floating)):
            return int(obj) if isinstance(obj, np.integer) else float(obj)
        elif isinstance(obj, np.ndarray):
            return obj.tolist()
        elif isinstance(obj, dict):
            return {k: self._convert_to_python_types(v) for k, v in obj.items()}
        elif isinstance(obj, (list, tuple)):
            return [self._convert_to_python_types(item) for item in obj]
        elif isinstance(obj, np.bool_):
            return bool(obj)
        elif obj is np.ma.masked:
            return None
        return obj

    def analyze(self):
        try:
            self.capture = pyshark.FileCapture(self.pcap_path,
                                               keep_packets=False,
                                               display_filter='')
            packets = [p for p in self.capture]
            if not packets:
                return self.results

            self._calculate_basic_stats(packets)
            self._analyze_protocols(packets)
            self._identify_top_talkers(packets)
            self._detect_anomalies(packets)
            self._check_security_indicators(packets)
            self._analyze_traffic_patterns(packets)
            self._extract_timeline(packets)
            self._generate_visualizations(packets)

            self.results = self._convert_to_python_types(self.results)
            return self.results
        except Exception as e:
            self.results['error'] = str(e)
            return self.results
        finally:
            if self.capture:
                self.capture.close()

    def _calculate_basic_stats(self, packets):
        total_size = sum(int(p.length) for p in packets if hasattr(p, 'length'))
        durations = []
        for p in packets:
            try:
                if hasattr(p, 'sniff_time'):
                    durations.append(p.sniff_time.timestamp())
            except Exception:
                continue

        if durations:
            duration_seconds = float(max(durations) - min(durations))
            self.results['basic_stats'] = {
                'total_packets': len(packets),
                'total_bytes': int(total_size),
                'avg_packet_size': float(total_size / len(packets)) if packets else 0.0,
                'duration_seconds': duration_seconds,
                'packet_rate': float(len(packets) / duration_seconds) if duration_seconds > 0 else 0.0,
                'byte_rate': float(total_size / duration_seconds) if duration_seconds > 0 else 0.0,
                'start_time': datetime.fromtimestamp(min(durations)).isoformat() if durations else None,
                'end_time': datetime.fromtimestamp(max(durations)).isoformat() if durations else None,
            }
        else:
            self.results['basic_stats'] = {
                'total_packets': len(packets),
                'total_bytes': int(total_size),
                'avg_packet_size': float(total_size / len(packets)) if packets else 0.0,
                'duration_seconds': 0.0,
                'packet_rate': 0.0,
                'byte_rate': 0.0,
                'start_time': None,
                'end_time': None,
            }

    def _analyze_protocols(self, packets):
        protocol_counter = Counter()
        layer_counter = Counter()
        for p in packets:
            try:
                if hasattr(p, 'highest_layer'):
                    protocol_counter[p.highest_layer] += 1
                for layer in p.layers:
                    layer_counter[layer.layer_name] += 1
            except Exception:
                continue
        self.results['protocols'] = {
            'highest_layer_distribution': dict(protocol_counter.most_common()),
            'all_layers_distribution': dict(layer_counter.most_common()),
            'unique_protocols': int(len(set(protocol_counter.keys()))),
        }

    def _identify_top_talkers(self, packets):
        src_counter = Counter()
        dst_counter = Counter()
        conversation_counter = Counter()
        for p in packets:
            try:
                if hasattr(p, 'ip'):
                    src = p.ip.src
                    dst = p.ip.dst
                    src_counter[src] += 1
                    dst_counter[dst] += 1
                    conversation_counter[f"{src} ↔ {dst}"] += 1
            except Exception:
                continue
        self.results['top_talkers'] = {
            'top_sources': dict(src_counter.most_common(10)),
            'top_destinations': dict(dst_counter.most_common(10)),
            'top_conversations': dict(conversation_counter.most_common(10)),
        }

    def _detect_anomalies(self, packets):
        anomalies = {
            'large_packets': [],
            'small_packets': [],
            'rapid_fire': [],
            'unusual_ports': [],
        }
        packet_times = []
        port_usage = Counter()
        for i, p in enumerate(packets):
            try:
                if hasattr(p, 'length'):
                    size = int(p.length)
                    if size > 1500:
                        anomalies['large_packets'].append({
                            'index': i, 'size': size,
                            'protocol': p.highest_layer if hasattr(p, 'highest_layer') else 'Unknown',
                        })
                    elif size < 60:
                        anomalies['small_packets'].append({
                            'index': i, 'size': size,
                            'protocol': p.highest_layer if hasattr(p, 'highest_layer') else 'Unknown',
                        })
                if hasattr(p, 'sniff_time'):
                    packet_times.append(float(p.sniff_time.timestamp()))
                if hasattr(p, 'tcp'):
                    port_usage[int(p.tcp.srcport)] += 1
                    port_usage[int(p.tcp.dstport)] += 1
                elif hasattr(p, 'udp'):
                    port_usage[int(p.udp.srcport)] += 1
                    port_usage[int(p.udp.dstport)] += 1
            except Exception:
                continue

        if packet_times:
            try:
                time_diffs = np.diff(sorted(packet_times))
                rapid_indices = np.where(time_diffs < 0.001)[0]
                if len(rapid_indices) > 0:
                    anomalies['rapid_fire'] = [int(idx) for idx in rapid_indices[:10]]
            except Exception:
                anomalies['rapid_fire'] = []

        standard_ports = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389}
        for port, count in port_usage.most_common():
            if port not in standard_ports and count > 5:
                anomalies['unusual_ports'].append({'port': int(port), 'count': int(count)})

        self.results['anomalies'] = anomalies

    def _check_security_indicators(self, packets):
        security = {
            'suspicious_ips': [],
            'port_scans': [],
            'dns_tunneling': [],
            'malicious_patterns': [],
        }
        suspicious_ranges = [
            '10.0.0.0/8', '192.168.0.0/16', '172.16.0.0/12', '169.254.0.0/16',
        ]
        dns_queries = Counter()
        for p in packets:
            try:
                if hasattr(p, 'ip'):
                    src_ip = p.ip.src
                    dst_ip = p.ip.dst
                    for ip_range in suspicious_ranges:
                        try:
                            if ipaddress.ip_address(src_ip) in ipaddress.ip_network(ip_range):
                                if src_ip not in security['suspicious_ips']:
                                    security['suspicious_ips'].append(src_ip)
                            if ipaddress.ip_address(dst_ip) in ipaddress.ip_network(ip_range):
                                if dst_ip not in security['suspicious_ips']:
                                    security['suspicious_ips'].append(dst_ip)
                        except Exception:
                            continue
                if hasattr(p, 'dns') and hasattr(p.dns, 'qry_name'):
                    query = p.dns.qry_name.lower()
                    dns_queries[query] += 1
                    if len(query) > 50:
                        security['dns_tunneling'].append({'query': query, 'length': len(query)})
                if hasattr(p, 'tcp'):
                    tcp_flags = getattr(p.tcp, 'flags', '')
                    if 'SYN' in str(tcp_flags) and 'ACK' not in str(tcp_flags):
                        security['port_scans'].append({
                            'src': p.ip.src if hasattr(p, 'ip') else 'Unknown',
                            'dst': p.ip.dst if hasattr(p, 'ip') else 'Unknown',
                            'dport': p.tcp.dstport if hasattr(p.tcp, 'dstport') else 'Unknown',
                        })
            except Exception:
                continue

        for query, count in dns_queries.most_common():
            if count > 10 and any(pat in query for pat in ['exe', 'dll', 'bat', 'ps1', 'vbs']):
                security['malicious_patterns'].append({
                    'type': 'suspicious_dns', 'query': query, 'count': int(count),
                })

        self.results['security_indicators'] = security

    def _analyze_traffic_patterns(self, packets):
        patterns = {
            'protocol_bandwidth': {},
            'time_based_patterns': {},
            'burst_detection': {},
        }
        protocol_bytes = defaultdict(int)
        time_buckets = defaultdict(int)
        for p in packets:
            try:
                if hasattr(p, 'highest_layer') and hasattr(p, 'length'):
                    protocol_bytes[p.highest_layer] += int(p.length)
                if hasattr(p, 'sniff_time'):
                    minute_key = p.sniff_time.strftime('%Y-%m-%d %H:%M')
                    time_buckets[minute_key] += 1
            except Exception:
                continue

        patterns['protocol_bandwidth'] = {k: int(v) for k, v in dict(protocol_bytes).items()}

        if time_buckets:
            time_values = list(time_buckets.values())
            avg = float(np.mean(time_values)) if time_values else 0.0
            std = float(np.std(time_values)) if len(time_values) > 1 else 0.0
            patterns['time_based_patterns'] = {
                'avg_packets_per_minute': avg,
                'std_packets_per_minute': std,
                'max_packets_minute': int(max(time_values)) if time_values else 0,
                'min_packets_minute': int(min(time_values)) if time_values else 0,
                'peak_times': dict(sorted(time_buckets.items(), key=lambda x: x[1], reverse=True)[:5]),
            }

        if len(packets) > 100:
            window_size = 50
            bursts = []
            for i in range(0, len(packets) - window_size, window_size // 2):
                window = packets[i:i + window_size]
                packet_rate = len(window) / window_size
                if packet_rate > 10:
                    bursts.append({
                        'start_index': int(i),
                        'packet_rate': float(packet_rate),
                        'timestamp': window[0].sniff_time if hasattr(window[0], 'sniff_time') else None,
                    })
            patterns['burst_detection'] = bursts[:5]

        self.results['traffic_patterns'] = patterns

    def _extract_timeline(self, packets):
        timeline = []
        for i, p in enumerate(packets[:100]):
            try:
                event = {
                    'index': i,
                    'timestamp': p.sniff_time.isoformat() if hasattr(p, 'sniff_time') else None,
                    'protocol': p.highest_layer if hasattr(p, 'highest_layer') else 'Unknown',
                    'src': getattr(p.ip, 'src', 'Unknown') if hasattr(p, 'ip') else 'Unknown',
                    'dst': getattr(p.ip, 'dst', 'Unknown') if hasattr(p, 'ip') else 'Unknown',
                    'size': int(p.length) if hasattr(p, 'length') else 0,
                }
                if hasattr(p, 'tcp'):
                    event['tcp_flags'] = str(p.tcp.flags)
                if hasattr(p, 'http'):
                    event['http_method'] = getattr(p.http, 'request_method', '')
                    event['http_host'] = getattr(p.http, 'host', '')
                timeline.append(event)
            except Exception:
                continue
        self.results['timeline'] = timeline

    def _generate_visualizations(self, packets):
        visualizations = {}
        try:
            if self.results['protocols'].get('highest_layer_distribution'):
                protocols = self.results['protocols']['highest_layer_distribution']
                plt.figure(figsize=(8, 6))
                plt.pie(protocols.values(), labels=protocols.keys(), autopct='%1.1f%%')
                plt.title('Protocol Distribution')
                buf = io.BytesIO()
                plt.savefig(buf, format='png', bbox_inches='tight')
                plt.close()
                buf.seek(0)
                visualizations['protocol_pie'] = base64.b64encode(buf.read()).decode('utf-8')

            sizes = [int(p.length) for p in packets if hasattr(p, 'length')]
            if sizes:
                plt.figure(figsize=(10, 6))
                plt.hist(sizes, bins=50, alpha=0.7, color='#d63333')
                plt.xlabel('Packet Size (bytes)')
                plt.ylabel('Frequency')
                plt.title('Packet Size Distribution')
                plt.grid(True, alpha=0.3)
                buf = io.BytesIO()
                plt.savefig(buf, format='png', bbox_inches='tight')
                plt.close()
                buf.seek(0)
                visualizations['size_histogram'] = base64.b64encode(buf.read()).decode('utf-8')

            if self.results.get('timeline'):
                times, sizes = [], []
                for p in self.results['timeline']:
                    if p['timestamp']:
                        try:
                            times.append(datetime.fromisoformat(p['timestamp']).timestamp())
                            sizes.append(p['size'])
                        except Exception:
                            continue
                if times and sizes:
                    plt.figure(figsize=(12, 6))
                    plt.scatter(times, sizes, alpha=0.6, c='#d63333', s=10)
                    plt.xlabel('Time')
                    plt.ylabel('Packet Size (bytes)')
                    plt.title('Packet Timeline')
                    plt.grid(True, alpha=0.3)
                    plt.tight_layout()
                    buf = io.BytesIO()
                    plt.savefig(buf, format='png', bbox_inches='tight')
                    plt.close()
                    buf.seek(0)
                    visualizations['timeline_scatter'] = base64.b64encode(buf.read()).decode('utf-8')

            if self.results['top_talkers'].get('top_sources'):
                top_sources = self.results['top_talkers']['top_sources']
                plt.figure(figsize=(10, 6))
                plt.barh(list(top_sources.keys())[::-1], list(top_sources.values())[::-1], color='#6f1d1d')
                plt.xlabel('Packet Count')
                plt.title('Top Source IPs')
                plt.tight_layout()
                buf = io.BytesIO()
                plt.savefig(buf, format='png', bbox_inches='tight')
                plt.close()
                buf.seek(0)
                visualizations['top_sources'] = base64.b64encode(buf.read()).decode('utf-8')
        except Exception as e:
            visualizations['error'] = str(e)
        self.results['visualizations'] = visualizations


def analyze_pcap(pcap_path):
    return EnhancedPCAPAnalyzer(pcap_path).analyze()


# ---------------------------------------------------------------------------
# ClamAV installer / scanners
# ---------------------------------------------------------------------------
class ClamAVInstaller:
    def __init__(self, host, username, password, port=22):
        if not host or not username or not password:
            raise ValueError("Missing required connection parameters")
        self.host = host
        self.username = username
        self.password = password
        self.port = int(port)
        self.ssh = None
        self.sftp = None
        self.os_type = None
        self.distro = None
        self.connected = False

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.sftp:
            self.sftp.close()
        if self.ssh:
            self.ssh.close()
        return False

    def connect(self, timeout=30):
        if self.connected and self.ssh.get_transport().is_active():
            return True
        self.ssh = paramiko.SSHClient()
        self.ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            self.ssh.connect(
                hostname=self.host, port=self.port,
                username=self.username, password=self.password,
                timeout=timeout, banner_timeout=timeout + 15, auth_timeout=timeout,
            )
            self.sftp = self.ssh.open_sftp()
            self.connected = True
            return True
        except Exception as e:
            self.connected = False
            if self.sftp:
                self.sftp.close()
            if self.ssh:
                self.ssh.close()
            raise Exception(f"Connection failed: {str(e)}")

    def execute_command(self, command, wait=True):
        if command.startswith("sudo ") or command in [
            "apt-get update", "apt-get install",
            "dnf install", "yum install", "zypper install",
        ]:
            full_command = f"echo '{self.password}' | sudo -S bash -c '{command}'"
        else:
            full_command = command
        stdin, stdout, stderr = self.ssh.exec_command(full_command)
        if wait:
            exit_status = stdout.channel.recv_exit_status()
            output = stdout.read().decode().strip()
            error = stderr.read().decode().strip()
            return exit_status, output, error
        return None, None, None

    def detect_os(self):
        try:
            stdin, stdout, stderr = self.ssh.exec_command("uname -s")
            uname_output = stdout.read().decode('utf-8', errors='ignore').strip().lower()
            if "linux" in uname_output:
                self.os_type = 'linux'
                stdin, stdout, stderr = self.ssh.exec_command(
                    "cat /etc/os-release || lsb_release -a || echo 'NO_DISTRO'"
                )
                os_details = stdout.read().decode('utf-8', errors='ignore').strip().lower()
                for distro, key in [
                    ('ubuntu', 'ubuntu'), ('debian', 'debian'),
                    ('centos', 'centos'), ('rhel', 'centos'),
                    ('fedora', 'fedora'), ('opensuse', 'opensuse'),
                    ('suse', 'opensuse'),
                ]:
                    if key in os_details:
                        self.distro = distro
                        break
                else:
                    self.distro = 'linux'
                return True

            win_commands = [
                'powershell -Command "(Get-CimInstance Win32_OperatingSystem).Caption"',
                'powershell -Command "wmic os get caption"',
            ]
            for cmd in win_commands:
                stdin, stdout, stderr = self.ssh.exec_command(cmd)
                output = stdout.read().decode('utf-8', errors='ignore').strip()
                if any(k in output for k in ["Microsoft", "Windows", "windows"]):
                    self.os_type = 'windows'
                    low = output.lower()
                    if "windows 11" in low:
                        self.distro = 'windows11'
                    elif "windows 10" in low:
                        self.distro = 'windows10'
                    elif "server" in low:
                        self.distro = 'windowsserver'
                    else:
                        self.distro = 'windows'
                    return True
            return False
        except Exception as e:
            print(f"OS detection error: {str(e)}")
            return False

    def install(self):
        try:
            self.connect()
            if not self.detect_os():
                return False, "Failed to detect operating system"
            if self.os_type == 'linux':
                return self.install_linux()
            elif self.os_type == 'windows':
                return self.install_windows()
            else:
                return False, f"Unsupported operating system: {self.os_type}"
        except Exception as e:
            return False, f"Connection/Installation error: {str(e)}"
        finally:
            if self.ssh:
                self.ssh.close()

    def install_linux(self):
        if self.distro in ['ubuntu', 'debian']:
            commands = [
                "sudo apt-get update -o DPkg::Lock::Timeout=60",
                "sudo apt-get install -y clamav clamav-daemon",
            ]
        elif self.distro in ['centos', 'fedora', 'rocky', 'almalinux']:
            commands = [
                "sudo dnf install -y clamav clamd clamav-update || sudo yum install -y clamav clamd clamav-update"
            ]
        elif self.distro == 'opensuse':
            commands = ["sudo zypper --non-interactive install clamav"]
        else:
            return False, "Unsupported Linux distribution"

        for cmd in commands:
            exit_status, _, error = self.execute_command(cmd)
            if exit_status != 0:
                return False, f"Installation failed: {error}"
        return True, "ClamAV installed successfully on Linux"

    def transfer_file(self, local_path, remote_path):
        try:
            self.sftp.put(local_path, remote_path)
            return True, "File transferred successfully"
        except Exception as e:
            return False, f"File transfer failed: {str(e)}"

    def install_windows(self):
        try:
            local_msi_path = config.LOCAL_INSTALL_FILE
            remote_msi_path = config.REMOTE_INSTALL_FILE
            local_cvd_path = config.LOCAL_CVD_FILE
            remote_cvd_path = "C:/Program Files/ClamAV/database/daily.cvd"

            success, message = self.transfer_file(local_msi_path, remote_msi_path)
            if not success:
                return False, message

            install_cmd = (
                f"msiexec /i {remote_msi_path} /quiet /qn /norestart "
                "ADDLOCAL=ALL INSTALLDIR=\"C:\\Program Files\\ClamAV\""
            )
            exit_status, _, error = self.execute_command(install_cmd)
            if exit_status != 0:
                return False, f"Installation failed: {error}"

            config_commands = [
                "mkdir \"C:\\Program Files\\ClamAV\\database\"",
                "copy \"C:\\Program Files\\ClamAV\\conf_examples\\clamd.conf.sample\" \"C:\\Program Files\\ClamAV\\clamd.conf\"",
                "copy \"C:\\Program Files\\ClamAV\\conf_examples\\freshclam.conf.sample\" \"C:\\Program Files\\ClamAV\\freshclam.conf\"",
                "(Get-Content \"C:\\Program Files\\ClamAV\\clamd.conf\") | ForEach-Object { $_ -replace '^Example', '#Example' } | Set-Content \"C:\\Program Files\\ClamAV\\clamd.conf\"",
            ]
            for cmd in config_commands:
                exit_status, _, error = self.execute_command(cmd)
                if exit_status != 0:
                    return False, f"Configuration failed: {error}"

            success, message = self.transfer_file(local_cvd_path, remote_cvd_path)
            if not success:
                return False, f"Failed to transfer daily.cvd: {message}"
            return True, "ClamAV installed, configured, and database transferred successfully"
        except Exception as e:
            return False, f"Windows installation error: {str(e)}"
        finally:
            if self.sftp:
                try:
                    self.sftp.remove(remote_msi_path)
                except Exception:
                    pass

    def update_database(self, timeout=300):
        try:
            self.connect()
            stdin, stdout, stderr = self.ssh.exec_command("uname")
            os_type = stdout.read().decode().strip()
            if "Linux" in os_type:
                self.os_type = 'linux'
                cmd = "sudo freshclam --verbose"
            else:
                stdin, stdout, stderr = self.ssh.exec_command("ver")
                if "Microsoft" in stdout.read().decode():
                    self.os_type = 'windows'
                    cmd = '"C:\\Program Files\\ClamAV\\freshclam.exe" --verbose'
                else:
                    return False, "Unsupported operating system"

            chan = self.ssh.get_transport().open_session()
            chan.settimeout(timeout)
            chan.exec_command(cmd)
            output = []
            while not chan.exit_status_ready():
                if chan.recv_ready():
                    output.append(chan.recv(1024).decode('utf-8', errors='ignore'))
                if chan.recv_stderr_ready():
                    output.append(f"Error: {chan.recv_stderr(1024).decode('utf-8', errors='ignore')}")
                time.sleep(0.1)
            if chan.recv_ready():
                output.append(chan.recv(1024).decode('utf-8', errors='ignore'))
            if chan.recv_stderr_ready():
                output.append(chan.recv_stderr(1024).decode('utf-8', errors='ignore'))
            exit_status = chan.recv_exit_status()
            output_str = ''.join(output).strip()
            if exit_status != 0:
                return False, f"Update failed: {output_str}"
            return True, output_str
        except socket.timeout:
            return False, "Operation timed out"
        except paramiko.AuthenticationException:
            return False, "Authentication failed"
        except paramiko.SSHException as e:
            return False, f"SSH error: {str(e)}"
        except Exception as e:
            return False, f"Update error: {str(e)}"
        finally:
            if self.ssh:
                self.ssh.close()


class IOCScanner:
    def __init__(self):
        self.yara_rules = self._load_yara_rules()
        self.ioc_database = self._load_ioc_database()

    def _load_yara_rules(self):
        rules = {}
        yara_dir = os.path.join(IOC_RULES_DIR, 'yara')
        try:
            if not os.path.exists(yara_dir):
                os.makedirs(yara_dir, exist_ok=True)
                self._download_default_rules()
                return rules
            for rule_file in os.listdir(yara_dir):
                if rule_file.endswith(('.yar', '.yara')):
                    try:
                        rules[rule_file] = yara.compile(filepath=os.path.join(yara_dir, rule_file))
                    except yara.Error as e:
                        print(f"Error loading YARA rule {rule_file}: {str(e)}")
        except Exception as e:
            print(f"Error loading YARA rules: {str(e)}")
        return rules

    def _load_ioc_database(self):
        db_path = os.path.join(IOC_RULES_DIR, 'ioc_database.json')
        if os.path.exists(db_path):
            try:
                with open(db_path, 'r') as f:
                    return json.load(f)
            except Exception:
                return {'hashes': [], 'domains': [], 'ips': []}
        return {'hashes': [], 'domains': [], 'ips': []}

    def scan_file(self, file_path):
        results = {
            'basic_info': {},
            'yara_matches': [],
            'ioc_matches': [],
            'threat_score': 0,
        }
        try:
            file_stats = os.stat(file_path)
            results['basic_info'] = {
                'filename': os.path.basename(file_path),
                'size': file_stats.st_size,
                'created': datetime.fromtimestamp(file_stats.st_ctime).isoformat(),
                'modified': datetime.fromtimestamp(file_stats.st_mtime).isoformat(),
                'file_type': magic.from_file(file_path),
                'md5': self._calculate_hash(file_path, 'md5'),
                'sha1': self._calculate_hash(file_path, 'sha1'),
                'sha256': self._calculate_hash(file_path, 'sha256'),
            }
            file_hash = results['basic_info']['sha256']
            if file_hash in self.ioc_database['hashes']:
                results['ioc_matches'].append({'type': 'hash', 'value': file_hash, 'severity': 'high'})
                results['threat_score'] += 80

            for rule_name, rule in self.yara_rules.items():
                try:
                    matches = rule.match(file_path)
                    if matches:
                        results['yara_matches'].extend([{
                            'rule': rule_name, 'tags': m.tags,
                            'meta': m.meta,
                            'strings': [str(s) for s in m.strings],
                        } for m in matches])
                        severity = matches[0].meta.get('severity', 'medium').lower()
                        results['threat_score'] += (
                            50 if severity == 'high' else
                            30 if severity == 'medium' else 10
                        )
                except Exception:
                    continue
            results['threat_level'] = self._determine_threat_level(results['threat_score'])
        except Exception as e:
            results['error'] = str(e)
        return results

    def _calculate_hash(self, file_path, algorithm='sha256'):
        h = getattr(hashlib, algorithm)()
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                h.update(chunk)
        return h.hexdigest()

    def _determine_threat_level(self, score):
        if score >= 80:
            return 'Critical'
        elif score >= 50:
            return 'High'
        elif score >= 30:
            return 'Medium'
        elif score >= 10:
            return 'Low'
        return 'None'


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
session_store = {}


@app.route('/update-databases')
@login_required
def update_databases():
    session_token = request.args.get('session_token', '')
    if session_token not in session_store:
        def generate():
            yield "data: ❌ Invalid or expired session token\n\n"
        return Response(generate(), mimetype='text/event-stream')

    sess = session_store[session_token]
    hosts = sess['hosts'].split(',')
    username = sess['username']
    password = sess['password']

    def generate():
        try:
            if not hosts or not username or not password:
                yield "data: ❌ Missing hosts, username, or password\n\n"
                return
            valid_hosts = []
            for host in hosts:
                host = host.strip()
                try:
                    ipaddress.ip_address(host)
                    valid_hosts.append(host)
                except ValueError:
                    yield f"data: ❌ Invalid IP address: {host}\n\n"
                    continue
            if not valid_hosts:
                yield "data: ❌ No valid hosts provided\n\n"
                return
            yield "data: 🔄 Starting database update on remote hosts...\n\n"
            total_hosts = len(valid_hosts)
            progress_per_host = 100.0 / total_hosts
            current_progress = 0

            def process_host(host):
                installer = ClamAVInstaller(host, username, password)
                try:
                    success, message = installer.update_database()
                    return host, success, message
                except Exception as e:
                    return host, False, f"Update failed: {str(e)}"
                finally:
                    if installer.ssh:
                        installer.ssh.close()

            with ThreadPoolExecutor(max_workers=5) as executor:
                futures = [executor.submit(process_host, host) for host in valid_hosts]
                for future in concurrent.futures.as_completed(futures):
                    host, success, message = future.result()
                    current_progress += progress_per_host
                    yield f"data: PROGRESS:{min(round(current_progress), 100)}\n\n"
                    status = "✅" if success else "❌"
                    for line in message.split('\n'):
                        if line.strip():
                            yield f"data: {status} {host}: {line.strip()}\n\n"
            yield "data: COMPLETED\n\n"
            yield "data: END\n\n"
        except GeneratorExit:
            yield "data: 🔌 Client disconnected\n\n"
        except Exception as e:
            yield f"data: ❌ Global error: {str(e)}\n\n"
        finally:
            if session_token in session_store:
                del session_store[session_token]

    response = Response(generate(), mimetype='text/event-stream')
    response.headers['X-Accel-Buffering'] = 'no'
    response.headers['Cache-Control'] = 'no-cache'
    return response


@app.route('/update')
@login_required
def update_page():
    return render_template(
        'update.html',
        os=get_os(), ip=get_lan_ip(),
        time=datetime.now().strftime("%H:%M:%S"),
    )


@app.route('/start-update-session', methods=['POST'])
@login_required
def start_update_session():
    try:
        data = request.get_json()
        hosts = data.get('hosts', '')
        username = data.get('username', '')
        password = data.get('password', '')
        if not hosts or not username or not password:
            return jsonify({'success': False, 'message': 'Missing hosts, username, or password'}), 400
        session_token = str(uuid.uuid4())
        session_store[session_token] = {
            'hosts': hosts, 'username': username, 'password': password,
            'created_at': time.time(),
        }
        for token, sess in list(session_store.items()):
            if time.time() - sess['created_at'] > 3600:
                del session_store[token]
        return jsonify({'success': True, 'session_token': session_token})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        if not username or not password:
            flash('Username and password are required', 'danger')
            return render_template('login.html')

        if username == config.USERNAME and password == config.PASSWORD:
            user = User(
                user_id=1,
                username=config.USERNAME,
                full_name=getattr(config, 'FULL_NAME', config.USERNAME),
                access_token='',
            )
            login_user(user)
            try:
                get_db_manager().record_login_attempt(username, True, request.remote_addr)
            except Exception as e:
                app.logger.warning(f"Could not log login attempt: {e}")
            flash('Login successful!', 'success')
            next_page = request.args.get('next')
            return redirect(next_page or url_for('index'))

        try:
            get_db_manager().record_login_attempt(username, False, request.remote_addr)
        except Exception as e:
            app.logger.warning(f"Could not log failed login attempt: {e}")
        flash('Invalid username or password', 'danger')

    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))


def humanize_bytes(num, suffix="B"):
    for unit in ["", "K", "M", "G", "T", "P"]:
        if abs(num) < 1024.0:
            return f"{num:.1f} {unit}{suffix}"
        num /= 1024.0
    return f"{num:.1f} P{suffix}"


app.jinja_env.filters['humanize_bytes'] = humanize_bytes


@app.route('/')
@login_required
def index():
    cpu_percent = psutil.cpu_percent(interval=0.5)
    ram_percent = psutil.virtual_memory().percent
    net_io = psutil.net_io_counters()
    return render_template(
        'main.html',
        os=get_os(),
        ip=get_lan_ip(),
        clamav_path_linux="/usr/bin/clamscan",
        clamav_db_path_linux="/var/lib/clamav",
        clamav_path_windows="C:\\Program Files\\ClamAV\\clamscan.exe",
        clamav_db_path_windows="C:\\Program Files\\ClamAV\\database",
        time=datetime.now().strftime("%H:%M"),
        cpu=cpu_percent,
        ram=ram_percent,
        net_packets_sent=net_io.packets_sent,
        net_packets_recv=net_io.packets_recv,
        net_bytes_sent=net_io.bytes_sent,
        net_bytes_recv=net_io.bytes_recv,
    )


# ---------------------------------------------------------------------------
# ClamAV / Maldet / YARA scanners
# ---------------------------------------------------------------------------
class ClamAVScanner:
    @staticmethod
    def is_available():
        try:
            return shutil.which("clamscan") is not None
        except Exception:
            return False

    @staticmethod
    def scan_file(file_path):
        results = {'detected': False, 'virus_name': None, 'output': '', 'error': None}
        try:
            clam_path = shutil.which("clamscan")
            if not clam_path:
                if get_os() == "Windows":
                    for path in [
                        r"C:\Program Files\ClamAV\clamscan.exe",
                        r"C:\Program Files (x86)\ClamAV\clamscan.exe",
                    ]:
                        if os.path.exists(path):
                            clam_path = path
                            break
                if not clam_path:
                    results['error'] = "ClamAV not found"
                    return results
            cmd = [clam_path, '--no-summary', '--infected', file_path]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            results['output'] = process.stdout + process.stderr
            if process.returncode == 1:
                results['detected'] = True
                for line in process.stdout.split('\n'):
                    if ': ' in line and 'FOUND' in line:
                        parts = line.split(': ')
                        if len(parts) > 1:
                            results['virus_name'] = parts[1].split(' FOUND')[0]
                            break
        except subprocess.TimeoutExpired:
            results['error'] = "Scan timeout exceeded"
        except FileNotFoundError:
            results['error'] = "ClamAV not found"
        except Exception as e:
            results['error'] = str(e)
        return results

    @staticmethod
    def scan_directory(directory_path):
        results = {
            'detected': False, 'infected_files': [],
            'total_files': 0, 'error': None,
        }
        try:
            clam_path = shutil.which("clamscan")
            if not clam_path:
                if get_os() == "Windows":
                    for path in [
                        r"C:\Program Files\ClamAV\clamscan.exe",
                        r"C:\Program Files (x86)\ClamAV\clamscan.exe",
                    ]:
                        if os.path.exists(path):
                            clam_path = path
                            break
                if not clam_path:
                    results['error'] = "ClamAV not found"
                    return results
            cmd = [clam_path, '--recursive', '--no-summary', '--infected', directory_path]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            output = process.stdout + process.stderr
            for line in output.split('\n'):
                if ': ' in line and 'FOUND' in line:
                    parts = line.split(': ')
                    if len(parts) > 1:
                        results['infected_files'].append({
                            'file': os.path.basename(parts[0]),
                            'path': parts[0],
                            'virus': parts[1].split(' FOUND')[0],
                        })
            results['detected'] = len(results['infected_files']) > 0
            results['total_files'] = len([
                f for f in os.listdir(directory_path)
                if os.path.isfile(os.path.join(directory_path, f))
            ])
        except Exception as e:
            results['error'] = str(e)
        return results


class MaldetScanner:
    @staticmethod
    def is_available():
        if get_os() != "Linux":
            return False
        try:
            return shutil.which("maldet") is not None
        except Exception:
            return False

    @staticmethod
    def scan_file(file_path):
        results = {'detected': False, 'malware_name': None, 'output': '', 'error': None}
        if get_os() != "Linux":
            results['error'] = "Maldet is only available on Linux"
            return results
        try:
            maldet_path = shutil.which("maldet")
            if not maldet_path:
                for path in [
                    '/usr/local/maldetect/maldet',
                    '/usr/local/bin/maldet',
                    '/opt/maldetect/maldet',
                    '/usr/bin/maldet',
                ]:
                    if os.path.exists(path) and os.access(path, os.X_OK):
                        maldet_path = path
                        break
                if not maldet_path:
                    results['error'] = "Maldet not found"
                    return results
            os.makedirs(MALDET_TEMP_DIR, exist_ok=True)
            temp_file = os.path.join(MALDET_TEMP_DIR, os.path.basename(file_path))
            shutil.copy2(file_path, temp_file)
            if not os.path.exists(temp_file):
                results['error'] = "Failed to copy file to temp directory"
                return results
            cmd = [maldet_path, '--scan-all', temp_file]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            results['output'] = process.stdout + process.stderr
            if "malware found" in process.stdout.lower() or "infected" in process.stdout.lower():
                results['detected'] = True
                for line in process.stdout.split('\n'):
                    if "infected:" in line.lower() or "malware:" in line.lower():
                        parts = line.split(':')
                        if len(parts) >= 2:
                            malware_info = parts[1].strip().split(' ')[0]
                            if malware_info and malware_info != ' ':
                                results['malware_name'] = malware_info
                                break
                        elif "FOUND" in line:
                            parts = line.split('FOUND')
                            if len(parts) >= 2:
                                results['malware_name'] = parts[0].strip().split(':')[-1].strip()
                                break
            if os.path.exists(temp_file):
                os.remove(temp_file)
        except subprocess.TimeoutExpired:
            results['error'] = "Maldet scan timeout (120s)"
        except Exception as e:
            results['error'] = f"Maldet error: {str(e)}"
        return results


class YaraScanner:
    def __init__(self):
        self.rules = self._load_rules()

    def _load_rules(self):
        rules = {}
        if not os.path.exists(YARA_RULES_DIR):
            return rules
        for rule_file in os.listdir(YARA_RULES_DIR):
            if rule_file.endswith(('.yar', '.yara')):
                try:
                    rules[rule_file] = yara.compile(filepath=os.path.join(YARA_RULES_DIR, rule_file))
                except Exception as e:
                    print(f"Error loading YARA rule {rule_file}: {e}")
        return rules

    def scan_file(self, file_path):
        results = {'matches': [], 'total_rules': len(self.rules), 'matched_rules': 0}
        for rule_name, rule in self.rules.items():
            try:
                matches = rule.match(file_path)
                if matches:
                    for m in matches:
                        results['matches'].append({
                            'rule': rule_name,
                            'rule_name': m.rule,
                            'tags': m.tags,
                            'meta': m.meta,
                            'strings': [str(s) for s in m.strings[:5]],
                        })
                    results['matched_rules'] += len(matches)
            except Exception:
                continue
        return results

    @staticmethod
    def download_sample_rules():
        sample_rules = {
            'webshell.yar': '''
rule Webshell_Base64 {
    meta:
        description = "Detects base64 encoded strings commonly found in webshells"
        author = "threadbox"
        severity = "high"
    strings:
        $base64 = /[A-Za-z0-9+\\/]{40,}={0,2}/
        $eval = "eval(" nocase
        $system = "system(" nocase
        $exec = "exec(" nocase
        $passthru = "passthru(" nocase
        $shell_exec = "shell_exec(" nocase
    condition:
        $eval or $system or $exec or $passthru or $shell_exec or #base64 > 5
}

rule Suspicious_Strings {
    meta:
        description = "Detects suspicious strings commonly found in malware"
        author = "threadbox"
        severity = "medium"
    strings:
        $cmd = "cmd.exe" nocase
        $powershell = "powershell" nocase
        $wscript = "wscript" nocase
        $cscript = "cscript" nocase
        $regedit = "regedit" nocase
        $taskkill = "taskkill" nocase
    condition:
        any of them
}
''',
            'malware_generic.yar': '''
rule Malware_Generic_Packer {
    meta:
        description = "Detects generic packer signatures"
        author = "threadbox"
        severity = "medium"
    strings:
        $upx0 = "UPX0"
        $upx1 = "UPX1"
        $upx2 = "UPX!"
        $aspack = "Aspack"
        $petite = "Petite"
        $mew = "MEW"
    condition:
        any of them
}

rule Anti_Debugging {
    meta:
        description = "Detects anti-debugging techniques"
        author = "threadbox"
        severity = "high"
    strings:
        $ptrace = "ptrace" nocase
        $isdebuggerpresent = "IsDebuggerPresent" nocase
        $checkremotedebugger = "CheckRemoteDebuggerPresent" nocase
        $ntqueryinfo = "NtQueryInformationProcess" nocase
    condition:
        any of them
}
''',
        }
        for rule_name, rule_content in sample_rules.items():
            rule_path = os.path.join(YARA_RULES_DIR, rule_name)
            if not os.path.exists(rule_path):
                with open(rule_path, 'w') as f:
                    f.write(rule_content)
                print(f"✅ Created sample YARA rule: {rule_name}")


class ComprehensiveFileScanner:
    def __init__(self):
        self.clamav_available = ClamAVScanner.is_available()
        self.maldet_available = MaldetScanner.is_available()
        self.yara_scanner = YaraScanner()
        if len(self.yara_scanner.rules) == 0:
            YaraScanner.download_sample_rules()
            self.yara_scanner = YaraScanner()

    def scan_file(self, file_path):
        results = {
            'file_info': self._get_file_info(file_path),
            'clamav': None,
            'maldet': None,
            'yara': None,
            'detections': [],
            'threat_score': 0,
            'verdict': 'CLEAN',
            'scan_timestamp': datetime.now().isoformat(),
        }
        if self.clamav_available:
            clamav_results = ClamAVScanner.scan_file(file_path)
            results['clamav'] = clamav_results
            if clamav_results['detected']:
                results['detections'].append({
                    'scanner': 'ClamAV',
                    'threat': clamav_results['virus_name'],
                    'severity': 'high',
                })
                results['threat_score'] += 30

        if self.maldet_available:
            maldet_results = MaldetScanner.scan_file(file_path)
            results['maldet'] = maldet_results
            if maldet_results['detected']:
                results['detections'].append({
                    'scanner': 'Maldet',
                    'threat': maldet_results['malware_name'],
                    'severity': 'high',
                })
                results['threat_score'] += 30

        yara_results = self.yara_scanner.scan_file(file_path)
        results['yara'] = yara_results
        for match in yara_results['matches']:
            severity = match['meta'].get('severity', 'medium').lower()
            points = 20 if severity == 'high' else 10 if severity == 'medium' else 5
            results['detections'].append({
                'scanner': 'YARA',
                'threat': match['rule_name'],
                'rule': match['rule'],
                'severity': severity,
                'points': points,
            })
            results['threat_score'] += points

        if results['threat_score'] >= 50:
            results['verdict'] = 'HIGHLY_MALICIOUS'
        elif results['threat_score'] >= 30:
            results['verdict'] = 'MALICIOUS'
        elif results['threat_score'] >= 10:
            results['verdict'] = 'SUSPICIOUS'
        else:
            results['verdict'] = 'CLEAN'
        return results

    def _get_file_info(self, file_path):
        file_stats = os.stat(file_path)
        return {
            'filename': os.path.basename(file_path),
            'size': file_stats.st_size,
            'created': datetime.fromtimestamp(file_stats.st_ctime).isoformat(),
            'modified': datetime.fromtimestamp(file_stats.st_mtime).isoformat(),
            'file_type': magic.from_file(file_path) if magic else 'Unknown',
            'md5': self._calculate_hash(file_path, 'md5'),
            'sha1': self._calculate_hash(file_path, 'sha1'),
            'sha256': self._calculate_hash(file_path, 'sha256'),
        }

    def _calculate_hash(self, file_path, algorithm='sha256'):
        h = getattr(hashlib, algorithm)()
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                h.update(chunk)
        return h.hexdigest()


@app.route('/file-scan')
@login_required
def file_scan_page():
    return render_template(
        'file_scan.html',
        os=get_os(), ip=get_lan_ip(),
        clamav_available=ClamAVScanner.is_available(),
        maldet_available=MaldetScanner.is_available(),
        time=datetime.now().strftime("%H:%M:%S"),
    )


@app.route('/upload-scan-file', methods=['POST'])
@login_required
def upload_scan_file():
    try:
        app.logger.debug("=" * 60)
        app.logger.debug("FILE UPLOAD REQUEST")
        app.logger.debug("=" * 60)
        app.logger.debug(f"Content-Type: {request.content_type}")
        app.logger.debug(f"Content-Length: {request.content_length}")

        if 'scanfile' not in request.files:
            app.logger.warning("No scanfile in request")
            flash("❌ No file uploaded", "danger")
            return redirect(url_for('file_scan_page'))

        file = request.files['scanfile']
        app.logger.debug(f"File received: {file.filename}")

        if file.filename == '':
            flash("⚠ No file selected", "warning")
            return redirect(url_for('file_scan_page'))

        file.seek(0, os.SEEK_END)
        file_size = file.tell()
        file.seek(0)
        app.logger.debug(f"File size: {file_size} bytes ({file_size / 1024 / 1024:.2f} MB)")

        max_size = app.config.get('MAX_CONTENT_LENGTH', 500 * 1024 * 1024)
        if file_size > max_size:
            flash(f"❌ File too large. Maximum size: {max_size // (1024 * 1024)}MB", "danger")
            return redirect(url_for('file_scan_page'))

        filename = file.filename
        extension = filename.rsplit('.', 1)[1].lower() if '.' in filename else ''
        always_allow = ['exe', 'dll', 'sys', 'msi', 'bin', 'elf']
        if extension not in always_allow and extension not in ALLOWED_EXTENSIONS:
            flash(f"❌ File type '{extension}' not allowed", "danger")
            return redirect(url_for('file_scan_page'))

        upload_folder = app.config.get('UPLOAD_FOLDER', '/tmp/threadbox/uploads')
        os.makedirs(upload_folder, exist_ok=True)

        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        safe_filename = secure_filename(filename)
        unique_filename = f"{timestamp}_{safe_filename}"
        file_path = os.path.join(upload_folder, unique_filename)

        try:
            with open(file_path, 'wb') as f:
                chunk_size = 8192
                total_written = 0
                while True:
                    chunk = file.read(chunk_size)
                    if not chunk:
                        break
                    f.write(chunk)
                    total_written += len(chunk)
                    if total_written % (1024 * 1024) == 0:
                        app.logger.debug(f"Upload progress: {total_written / 1024 / 1024:.2f} MB")
        except Exception as e:
            app.logger.error(f"Error saving file: {str(e)}")
            flash(f"❌ Error saving file: {str(e)}", "danger")
            return redirect(url_for('file_scan_page'))

        if not os.path.exists(file_path) or os.path.getsize(file_path) == 0:
            flash("❌ Failed to save uploaded file", "danger")
            return redirect(url_for('file_scan_page'))

        saved_size = os.path.getsize(file_path)
        app.logger.info(f"File saved. Size: {saved_size} bytes")

        try:
            if extension in ['exe', 'dll', 'sys'] and saved_size > 10 * 1024 * 1024:
                app.logger.info(f"Large EXE file ({saved_size / 1024 / 1024:.2f} MB) - lightweight scan")
                scanner = YaraScanner()
                yara_results = scanner.scan_file(file_path)
                with open(file_path, 'rb') as f:
                    md5 = hashlib.md5(f.read()).hexdigest()
                scan_results = {
                    'file_info': {
                        'filename': filename,
                        'size': saved_size,
                        'file_type': 'Large EXE file',
                        'md5': md5,
                    },
                    'clamav': {'skipped': True, 'reason': 'Large file (>10MB)'},
                    'maldet': {'skipped': True, 'reason': 'Large file (>10MB)'},
                    'yara': yara_results,
                    'detections': [],
                    'threat_score': 0,
                    'verdict': 'CLEAN',
                    'scan_timestamp': datetime.now().isoformat(),
                    'warning': 'Full scan skipped due to file size. Only YARA rules applied.',
                }
            else:
                scanner = ComprehensiveFileScanner()
                scan_results = scanner.scan_file(file_path)

            result_filename = f"scan_result_{timestamp}_{uuid.uuid4().hex[:6]}.json"
            result_path = os.path.join(SCAN_RESULTS_FOLDER, result_filename)
            with open(result_path, 'w') as f:
                json.dump(scan_results, f, indent=4, default=str)
            session['latest_scan_result'] = result_filename

            if os.path.exists(file_path):
                os.remove(file_path)

            flash("✅ File scanned successfully!", "success")
            return render_template(
                "file_scan_result.html",
                filename=filename,
                results=scan_results,
                result_file=result_filename,
                os=get_os(), ip=get_lan_ip(),
                time=datetime.now().strftime("%H:%M:%S"),
            )
        except Exception as e:
            app.logger.error(f"Scan error: {str(e)}", exc_info=True)
            if os.path.exists(file_path):
                try:
                    os.remove(file_path)
                except Exception:
                    pass
            flash(f"❌ Error scanning file: {str(e)}", "danger")
            return redirect(url_for('file_scan_page'))
    except Exception as e:
        app.logger.error(f"Upload error: {str(e)}", exc_info=True)
        flash(f"❌ Upload error: {str(e)}", "danger")
        return redirect(url_for('file_scan_page'))


@app.route('/download-scan-result')
@login_required
def download_scan_result():
    if 'latest_scan_result' not in session:
        flash("No scan result available for download", "warning")
        return redirect(url_for('file_scan_page'))
    result_filename = session['latest_scan_result']
    result_path = os.path.join(SCAN_RESULTS_FOLDER, result_filename)
    if not os.path.exists(result_path):
        flash("Result file not found", "danger")
        return redirect(url_for('file_scan_page'))
    try:
        return send_file(
            result_path, as_attachment=True,
            download_name=f"scan_analysis_{datetime.now().strftime('%Y%m%d')}.json",
            mimetype='application/json',
        )
    except Exception as e:
        flash(f"Error downloading file: {str(e)}", "danger")
        return redirect(url_for('file_scan_page'))


@app.route('/analyze-cfg')
@login_required
def cfg_analyze_page():
    return render_template(
        'ioc_scan.html',
        os=get_os(), ip=get_lan_ip(),
        time=datetime.now().strftime("%H:%M:%S"),
    )


@app.route('/analyze-cfg', methods=['POST'])
@login_required
def analyze_cfg():
    if 'cfgfile' not in request.files:
        flash("❌ No file uploaded", "danger")
        return redirect(url_for('cfg_analyze_page'))
    file = request.files['cfgfile']
    if file.filename == '':
        flash("⚠ No file selected", "warning")
        return redirect(url_for('cfg_analyze_page'))
    if not file.filename.lower().endswith(('.exe', '.dll', '.sys')):
        flash("❌ Only PE files (EXE, DLL, SYS) are supported for CFG analysis", "danger")
        return redirect(url_for('cfg_analyze_page'))
    try:
        temp_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'cfg_analysis')
        os.makedirs(temp_dir, exist_ok=True)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        safe_filename = secure_filename(file.filename)
        unique_filename = f"{timestamp}_{safe_filename}"
        file_path = os.path.join(temp_dir, unique_filename)
        file.save(file_path)

        analyzer = EnhancedCFGAnalyzer()
        results = analyzer.analyze_file(file_path)

        result_filename = f"cfg_result_{timestamp}_{uuid.uuid4().hex[:6]}.json"
        result_path = os.path.join(UPLOADS, result_filename)
        with open(result_path, 'w') as f:
            json.dump(results, f, indent=4, default=str)
        session['latest_cfg_result'] = result_filename

        os.remove(file_path)

        return render_template(
            'cfg_results.html',
            results=results,
            filename=file.filename,
            result_file=result_filename,
            os=get_os(), ip=get_lan_ip(),
            time=datetime.now().strftime("%H:%M:%S"),
            disassembly_count=len(results.get('disassembly', [])),
            dispatcher_count=results.get('cfg_analysis', {}).get('statistics', {}).get('total_dispatchers', 0),
        )
    except Exception as e:
        if 'file_path' in locals() and os.path.exists(file_path):
            os.remove(file_path)
        flash(f"❌ Error analyzing file: {str(e)}", "danger")
        return redirect(url_for('cfg_analyze_page'))


@app.route('/download-cfg-result')
@login_required
def download_cfg_result():
    if 'latest_cfg_result' not in session:
        flash("No CFG analysis result available for download", "warning")
        return redirect(url_for('cfg_analyze_page'))
    result_filename = session['latest_cfg_result']
    result_path = os.path.join(UPLOADS, result_filename)
    if not os.path.exists(result_path):
        flash("Result file not found", "danger")
        return redirect(url_for('cfg_analyze_page'))
    try:
        return send_file(
            result_path, as_attachment=True,
            download_name=f"cfg_analysis_{datetime.now().strftime('%Y%m%d')}.json",
            mimetype='application/json',
        )
    except Exception as e:
        flash(f"Error downloading file: {str(e)}", "danger")
        return redirect(url_for('cfg_analyze_page'))


# ---------------------------------------------------------------------------
# EnhancedCFGAnalyzer
# ---------------------------------------------------------------------------
class EnhancedCFGAnalyzer:
    def __init__(self):
        self.unicorn_available = self._check_unicorn()
        self.lief_available = self._check_lief()

    def _check_unicorn(self):
        try:
            from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
            return True
        except ImportError:
            return False

    def _check_lief(self):
        try:
            import lief
            return True
        except ImportError:
            return False

    def analyze_file(self, file_path):
        results = {
            'file_info': {},
            'pe_analysis': {},
            'disassembly': [],
            'cfg_analysis': {'dispatchers': [], 'deobfuscated': [], 'statistics': {}},
            'warnings': [],
        }
        try:
            results['file_info'] = {
                'filename': os.path.basename(file_path),
                'size': os.path.getsize(file_path),
                'md5': self._calculate_md5(file_path),
            }
            if self.lief_available:
                results['pe_analysis'] = self._analyze_pe(file_path)
            else:
                results['warnings'].append("LIEF not available - skipping PE analysis")

            results['disassembly'] = self._disassemble_file(file_path)

            if self.unicorn_available:
                with open(file_path, 'rb') as f:
                    binary_data = f.read()
                dispatchers = self._find_dispatchers(binary_data)
                results['cfg_analysis']['statistics']['total_dispatchers'] = len(dispatchers)
                for disp in dispatchers[:100]:
                    try:
                        analysis = self._analyze_dispatcher(binary_data, disp['offset'])
                        if analysis:
                            results['cfg_analysis']['deobfuscated'].append(analysis)
                    except Exception as e:
                        results['warnings'].append(
                            f"Dispatcher analysis error at {hex(disp['offset'])}: {str(e)}"
                        )
            else:
                results['warnings'].append("Unicorn not available - skipping CFG analysis")
            return results
        except Exception as e:
            results['error'] = str(e)
            return results

    def _calculate_md5(self, file_path):
        with open(file_path, 'rb') as f:
            return hashlib.md5(f.read()).hexdigest()

    def _analyze_pe(self, file_path):
        import lief
        binary = lief.parse(file_path)
        if not binary:
            return {"error": "Not a valid PE file"}
        pe_info = {
            'header': {
                'machine': str(binary.header.machine),
                'characteristics': [str(c) for c in binary.header.characteristics_list],
                'timestamp': binary.header.time_date_stamps,
            },
            'sections': [], 'imports': [], 'exports': [], 'resources': [],
        }
        for section in binary.sections:
            pe_info['sections'].append({
                'name': section.name,
                'virtual_size': hex(section.virtual_size),
                'size': hex(section.size),
                'entropy': section.entropy,
                'characteristics': [str(c) for c in section.characteristics_lists],
            })
        if binary.has_imports:
            for imp in binary.imports:
                import_entry = {'name': imp.name, 'entries': []}
                for entry in imp.entries:
                    import_entry['entries'].append({
                        'name': entry.name if entry.name else f"ordinal_{entry.ordinal}",
                        'iat_address': hex(entry.iat_address) if hasattr(entry, 'iat_address') else 'N/A',
                    })
                pe_info['imports'].append(import_entry)
        if binary.has_exports:
            for exp in binary.exported_functions:
                pe_info['exports'].append({'name': exp.name, 'address': hex(exp.address)})
        if binary.has_resources:
            try:
                if hasattr(binary.resources, 'childs'):
                    pe_info['resources'] = self._parse_resource_node(binary.resources)
                else:
                    pe_info['resources'] = self._parse_legacy_resources(binary.resources)
            except Exception as e:
                pe_info['resources'] = [{'error': f"Resource parsing failed: {str(e)}"}]
        return pe_info

    def _parse_resource_node(self, node, level=0):
        resources = []
        if hasattr(node, 'childs'):
            for child in node.childs:
                if child.is_directory:
                    resources.extend(self._parse_resource_node(child, level + 1))
                else:
                    resources.append({
                        'level': level,
                        'size': getattr(child, 'size', 0),
                        'offset': hex(getattr(child, 'offset_to_data', 0)),
                        'name': getattr(child, 'name', f"ID:{getattr(child, 'id', 'N/A')}"),
                        'type': self._get_resource_type(child),
                    })
        return resources

    def _parse_legacy_resources(self, resources):
        parsed = []
        for resource in resources.entries:
            try:
                parsed.append({
                    'type': str(resource.type),
                    'name': resource.name if hasattr(resource, 'name') and resource.name else f"ID:{resource.id}",
                    'size': resource.size,
                    'level': 0,
                    'offset': hex(resource.offset_to_data) if hasattr(resource, 'offset_to_data') else 'N/A',
                })
            except Exception:
                continue
        return parsed

    def _get_resource_type(self, resource):
        if hasattr(resource, 'type'):
            return str(resource.type)
        if hasattr(resource, 'id'):
            return self._map_resource_id(resource.id)
        return "UNKNOWN"

    def _map_resource_id(self, id):
        types = {
            1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU",
            5: "DIALOG", 6: "STRING", 7: "FONTDIR", 8: "FONT",
            9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE",
            12: "GROUP_CURSOR", 14: "GROUP_ICON", 16: "VERSION",
            17: "DLGINCLUDE", 19: "PLUGPLAY", 20: "VXD",
            21: "ANICURSOR", 22: "ANIICON", 23: "HTML", 24: "MANIFEST",
        }
        return types.get(id, f"UNKNOWN_{id}")

    def _disassemble_file(self, file_path, limit=1000):
        try:
            from capstone import Cs, CS_ARCH_X86, CS_MODE_64
            with open(file_path, 'rb') as f:
                code = f.read()
            md = Cs(CS_ARCH_X86, CS_MODE_64)
            disasm = []
            count = 0
            for i in md.disasm(code, 0x1000):
                disasm.append({
                    'address': hex(i.address),
                    'bytes': i.bytes.hex(),
                    'mnemonic': i.mnemonic,
                    'op_str': i.op_str,
                })
                count += 1
                if count >= limit:
                    break
            return disasm
        except ImportError:
            return [{"error": "Capstone not available for disassembly"}]
        except Exception as e:
            return [{"error": f"Disassembly failed: {str(e)}"}]

    def _find_dispatchers(self, binary_data):
        dispatchers = []
        patterns = [
            (b'\x48\xFF\xD0', 'CALL RAX'), (b'\xFF\xD0', 'CALL EAX'),
            (b'\x48\xFF\xE0', 'JMP RAX'), (b'\xFF\xE0', 'JMP EAX'),
            (b'\xFF\xD1', 'CALL ECX'), (b'\xFF\xD2', 'CALL EDX'),
            (b'\xFF\xD3', 'CALL EBX'),
            (b'\xFF\x14\x25', 'CALL DWORD PTR'), (b'\xFF\x24\x25', 'JMP DWORD PTR'),
        ]
        for pattern, insn_type in patterns:
            offset = 0
            while True:
                offset = binary_data.find(pattern, offset)
                if offset == -1:
                    break
                dispatchers.append({
                    'offset': offset, 'type': insn_type, 'bytes': pattern.hex(),
                })
                offset += len(pattern)
        return dispatchers

    def _analyze_dispatcher(self, binary_data, offset, window_size=128):
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
        from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RFLAGS
        try:
            start = max(0, offset - window_size)
            end = min(len(binary_data), offset + window_size)
            code = binary_data[start:end]
            adjusted_offset = offset - start
            BASE = 0x100000
            mu = Uc(UC_ARCH_X86, UC_MODE_64)
            mu.mem_map(BASE, 0x10000)
            mu.mem_write(BASE, code)

            def run_emulation(zf, cf):
                try:
                    mu.reg_write(UC_X86_REG_RFLAGS, (zf << 6) | cf)
                    mu.reg_write(UC_X86_REG_RAX, 0)
                    mu.emu_start(BASE, BASE + adjusted_offset)
                    mu.emu_start(BASE + adjusted_offset, BASE + adjusted_offset + 3)
                    return mu.reg_read(UC_X86_REG_RAX)
                except Exception:
                    return 0

            target_false = run_emulation(zf=0, cf=0)
            target_true = run_emulation(zf=1, cf=1)
            disasm_context = self._get_disasm_context(binary_data, offset)
            return {
                'offset': hex(offset),
                'type': 'CALL' if binary_data[offset] in (0xFF, 0x48 and binary_data[offset + 1] == 0xD0) else 'JMP',
                'target_false': hex(target_false),
                'target_true': hex(target_true),
                'disassembly': disasm_context,
                'bytes': binary_data[max(0, offset - 8):min(len(binary_data), offset + 8)].hex(),
            }
        except Exception as e:
            return {'offset': hex(offset), 'error': str(e)}

    def _get_disasm_context(self, binary_data, offset, context_size=5):
        try:
            from capstone import Cs, CS_ARCH_X86, CS_MODE_64
            start = max(0, offset - (context_size * 8))
            end = min(len(binary_data), offset + (context_size * 8))
            code = binary_data[start:end]
            md = Cs(CS_ARCH_X86, CS_MODE_64)
            md.detail = True
            context = []
            for i in md.disasm(code, 0):
                context.append({
                    'address': hex(i.address + start),
                    'bytes': i.bytes.hex(),
                    'mnemonic': i.mnemonic,
                    'op_str': i.op_str,
                    'is_target': (i.address + start) == offset,
                })
                if len(context) >= context_size * 2 + 1:
                    break
            return context
        except Exception:
            return []


# ---------------------------------------------------------------------------
# PCAP routes
# ---------------------------------------------------------------------------
@app.route('/pcap-scan')
@login_required
def pcap_scan_page():
    return render_template(
        'pcap_scan.html',
        os=os.uname().sysname,
        time=datetime.now().strftime("%H:%M:%S"),
    )


@app.route('/upload-pcap-file', methods=['POST'])
@login_required
def upload_pcap_file():
    if 'pcapfile' not in request.files:
        flash("❌ No file uploaded", "danger")
        return redirect(url_for('pcap_scan_page'))
    file = request.files['pcapfile']
    if file.filename == '':
        flash("⚠ No file selected", "warning")
        return redirect(url_for('pcap_scan_page'))

    file.seek(0, os.SEEK_END)
    file_size = file.tell()
    file.seek(0)
    if file_size > MAX_FILE_SIZE:
        flash("❌ File size exceeds maximum allowed (500MB)", "danger")
        return redirect(url_for('pcap_scan_page'))

    if file and allowed_file(file.filename) and file.filename.lower().endswith(('.pcap', '.pcapng')):
        filename = secure_filename(file.filename)
        upload_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(upload_path)
        try:
            analyzer = EnhancedPCAPAnalyzer(upload_path)
            data = analyzer.analyze()
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            result_filename = f"pcap_result_{timestamp}.json"
            result_path = os.path.join(UPLOADS, result_filename)
            with open(result_path, 'w') as f:
                json.dump(data, f, indent=4, default=str)
            session['latest_pcap_result'] = result_filename
        except Exception as e:
            os.remove(upload_path)
            flash(f"❌ Error analyzing file: {str(e)}", "danger")
            return redirect(url_for('pcap_scan_page'))
        os.remove(upload_path)
        flash("✅ PCAP file uploaded and analyzed successfully!", "success")
        return render_template(
            "pcap_result.html",
            data=data,
            filename=filename,
            result_file=result_filename,
            os=get_os(), ip=get_lan_ip(),
            time=datetime.now().strftime("%H:%M:%S"),
        )

    flash("❌ Invalid file type. Please upload a .pcap or .pcapng file.", "danger")
    return redirect(url_for('pcap_scan_page'))


@app.route('/download-pcap-result')
@login_required
def download_pcap_result():
    if 'latest_pcap_result' not in session:
        flash("No analysis result available for download", "warning")
        return redirect(url_for('pcap_scan_page'))
    result_filename = session['latest_pcap_result']
    result_path = os.path.join(UPLOADS, result_filename)
    if not os.path.exists(result_path):
        flash("Result file not found", "danger")
        return redirect(url_for('pcap_scan_page'))
    try:
        return send_file(
            result_path, as_attachment=True,
            download_name=f"pcap_analysis_{datetime.now().strftime('%Y%m%d')}.json",
            mimetype='application/json',
        )
    except Exception as e:
        flash(f"Error downloading file: {str(e)}", "danger")
        return redirect(url_for('pcap_scan_page'))


@app.route('/perform-pcap-scan', methods=['POST'])
@login_required
def perform_pcap_scan():
    data = request.get_json()
    path = data.get('path')

    def generate():
        yield "data: 🔍 Starting PCAP analysis...\n\n"
        try:
            results = pcap.analyze_pcap(path)
            yield "data: 📊 Protocol summary:\n"
            for proto, count in results['protocol_count'].items():
                yield f"data: - {count} packets of protocol {proto}\n"
            yield "\n"
            for pkt in results["packets"]:
                yield f"data: {describe_packet(pkt)}\n\n"
            yield "data: ✅ PCAP analysis completed\n\n"
        except Exception as e:
            yield f"data: ❌ Error during PCAP scan: {str(e)}\n\n"

    return Response(generate(), mimetype='text/event-stream')


# ---------------------------------------------------------------------------
# Pepper routes
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PEPPER_PATH = os.path.join(BASE_DIR, 'pepper.py')


@app.route('/pepper-analysis')
@login_required
def pepper_analysis_page():
    return render_template(
        'pepper_analysis.html',
        os=get_os(), ip=get_lan_ip(),
        time=datetime.now().strftime("%H:%M:%S"),
    )


@app.route('/upload-pepper-file', methods=['POST'])
@login_required
def upload_pepper_file():
    if 'pepperfile' not in request.files:
        flash("❌ No file uploaded", "danger")
        return redirect(url_for('pepper_analysis_page'))
    file = request.files['pepperfile']
    if file.filename == '':
        flash("⚠ No file selected", "warning")
        return redirect(url_for('pepper_analysis_page'))

    file.seek(0, os.SEEK_END)
    file_size = file.tell()
    file.seek(0)
    if file_size > MAX_FILE_SIZE:
        flash("❌ File size exceeds maximum allowed (500MB)", "danger")
        return redirect(url_for('pepper_analysis_page'))

    if not (file and allowed_file(file.filename) and file.filename.lower().endswith('.exe')):
        flash("❌ Only .exe files are allowed for Pepper analysis", "danger")
        return redirect(url_for('pepper_analysis_page'))

    upload_path = None
    result_path = None
    try:
        filename = secure_filename(file.filename)
        upload_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(upload_path)

        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        random_str = uuid.uuid4().hex[:6]
        result_filename = f"pepper_result_{timestamp}_{random_str}.txt"
        result_path = os.path.join(UPLOADS, result_filename)

        if not os.path.exists(PEPPER_PATH):
            raise FileNotFoundError(f"Pepper analysis script not found at {PEPPER_PATH}")

        with open(result_path, 'w') as result_file:
            result = subprocess.run(
                ['python', PEPPER_PATH, upload_path],
                stdout=result_file, stderr=subprocess.PIPE, text=True,
            )
        os.remove(upload_path)
        upload_path = None

        if result.returncode != 0:
            os.remove(result_path)
            result_path = None
            flash(f"❌ Error analyzing file: {result.stderr}", "danger")
            return redirect(url_for('pepper_analysis_page'))

        session['latest_pepper_result'] = result_filename
        with open(result_path, 'r') as f:
            clean_result = f.read()

        ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
        clean_result = ansi_escape.sub('', clean_result)
        clean_result = re.sub(r'<\/?[^>]+>', '', clean_result)
        clean_result = re.sub(r'#//[^\s]+', '', clean_result)

        sections = []
        current_section = []
        for line in clean_result.split('\n'):
            if line.strip().startswith('=' * 20):
                if current_section:
                    sections.append('\n'.join(current_section))
                    current_section = []
            else:
                current_section.append(line)
        if current_section:
            sections.append('\n'.join(current_section))

        flash("✅ File uploaded and analyzed successfully!", "success")
        return render_template(
            "pepper_result.html",
            filename=filename, sections=sections,
            result_file=result_filename,
            os=get_os(), ip=get_lan_ip(),
            time=datetime.now().strftime("%H:%M:%S"),
        )
    except Exception as e:
        if upload_path and os.path.exists(upload_path):
            os.remove(upload_path)
        if result_path and os.path.exists(result_path):
            os.remove(result_path)
        flash(f"❌ Error analyzing file: {str(e)}", "danger")
        return redirect(url_for('pepper_analysis_page'))


@app.route('/perform-pepper-analysis', methods=['POST'])
@login_required
def perform_pepper_analysis():
    data = request.get_json()
    path = data.get('path')

    def generate():
        yield "data: 🔍 Starting Pepper analysis...\n\n"
        try:
            process = subprocess.Popen(
                ['python', PEPPER_PATH, path],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            for line in iter(process.stdout.readline, ''):
                yield f"data: {line.strip()}\n\n"
            stderr = process.stderr.read()
            if stderr:
                yield f"data: ❌ Error: {stderr}\n\n"
            yield "data: ✅ Pepper analysis completed\n\n"
        except Exception as e:
            yield f"data: ❌ Error during Pepper analysis: {str(e)}\n\n"

    return Response(generate(), mimetype='text/event-stream')


@app.route('/download-pepper-result')
@login_required
def download_pepper_result():
    if 'latest_pepper_result' not in session:
        flash("No analysis result available for download", "warning")
        return redirect(url_for('pepper_analysis_page'))
    result_filename = session['latest_pepper_result']
    result_path = os.path.join(UPLOADS, result_filename)
    if not os.path.exists(result_path):
        flash("Result file not found", "danger")
        return redirect(url_for('pepper_analysis_page'))
    try:
        return send_file(
            result_path, as_attachment=True,
            download_name=f"pepper_analysis_{datetime.now().strftime('%Y%m%d')}.txt",
            mimetype='text/plain',
        )
    except Exception as e:
        flash(f"Error downloading file: {str(e)}", "danger")
        return redirect(url_for('pepper_analysis_page'))


# ---------------------------------------------------------------------------
# Malware analysis
# ---------------------------------------------------------------------------
@app.route('/malware-analysis')
@login_required
def malware_analysis_page():
    return render_template(
        'malware_analysis.html',
        os=get_os(), ip=get_lan_ip(),
        time=datetime.now().strftime("%H:%M:%S"),
    )


@app.route('/upload-malware-file', methods=['POST'])
@login_required
def upload_malware_file():
    if 'malwarefile' not in request.files:
        flash("❌ No file uploaded", "danger")
        return redirect(url_for('malware_analysis_page'))
    file = request.files['malwarefile']
    if file.filename == '':
        flash("⚠ No file selected", "warning")
        return redirect(url_for('malware_analysis_page'))

    file.seek(0, os.SEEK_END)
    file_size = file.tell()
    file.seek(0)
    if file_size > MAX_FILE_SIZE:
        flash("❌ File size exceeds maximum allowed (500MB)", "danger")
        return redirect(url_for('malware_analysis_page'))

    allowed_malware_extensions = {
        'exe', 'dll', 'scr', 'com', 'bat', 'cmd', 'ps1',
        'vbs', 'js', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
        'pdf', 'zip', 'rar', '7z',
    }
    if not (file and file.filename.lower().split('.')[-1] in allowed_malware_extensions):
        flash("❌ Invalid file type for malware analysis", "danger")
        return redirect(url_for('malware_analysis_page'))

    upload_path = None
    result_path = None
    try:
        filename = secure_filename(file.filename)
        upload_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(upload_path)

        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        random_str = uuid.uuid4().hex[:6]
        result_filename = f"malware_result_{timestamp}_{random_str}.json"
        result_path = os.path.join(UPLOADS, result_filename)

        analyzer = MalwareAnalyzer(upload_path)
        result = analyzer.run_analysis()
        with open(result_path, 'w') as f:
            json.dump(analyzer.results, f, indent=4)
        os.remove(upload_path)
        upload_path = None

        session['latest_malware_result'] = result_filename
        flash("✅ File uploaded and analyzed successfully!", "success")
        return render_template(
            "malware_result.html",
            filename=filename,
            results=analyzer.results,
            result_file=result_filename,
            os=get_os(), ip=get_lan_ip(),
            time=datetime.now().strftime("%H:%M:%S"),
        )
    except Exception as e:
        if upload_path and os.path.exists(upload_path):
            os.remove(upload_path)
        if result_path and os.path.exists(result_path):
            os.remove(result_path)
        flash(f"❌ Error analyzing file: {str(e)}", "danger")
        return redirect(url_for('malware_analysis_page'))


@app.route('/download-malware-result')
@login_required
def download_malware_result():
    if 'latest_malware_result' not in session:
        flash("No analysis result available for download", "warning")
        return redirect(url_for('malware_analysis_page'))
    result_filename = session['latest_malware_result']
    result_path = os.path.join(UPLOADS, result_filename)
    if not os.path.exists(result_path):
        flash("Result file not found", "danger")
        return redirect(url_for('malware_analysis_page'))
    try:
        return send_file(
            result_path, as_attachment=True,
            download_name=f"malware_analysis_{datetime.now().strftime('%Y%m%d')}.json",
            mimetype='application/json',
        )
    except Exception as e:
        flash(f"Error downloading file: {str(e)}", "danger")
        return redirect(url_for('malware_analysis_page'))


@app.route('/perform-malware-scan', methods=['POST'])
@login_required
def perform_malware_scan():
    data = request.get_json()
    path = data.get('path')

    def generate():
        yield "data: 🔍 Starting malware analysis...\n\n"
        try:
            analyzer = MalwareAnalyzer(path)
            result = analyzer.run_analysis()
            yield f"data: 📊 Analysis completed. Verdict: {result['verdict']}\n\n"
            yield f"data: 🎯 Malicious Score: {result['score']}\n\n"
            if 'detection_details' in analyzer.results:
                for detail in analyzer.results['detection_details']:
                    yield f"data: ⚠️ {detail['source'].upper()}: {detail['description']} ({detail['points']} points)\n\n"
            if result['verdict'] in ['MALICIOUS', 'HIGHLY_MALICIOUS']:
                yield "data: 🚨 MALICIOUS FILE DETECTED!\n\n"
            elif result['verdict'] == 'SUSPICIOUS':
                yield "data: ⚠️ Suspicious file detected\n\n"
            else:
                yield "data: ✅ File appears clean\n\n"
            yield "data: ✅ Malware analysis completed\n\n"
        except Exception as e:
            yield f"data: ❌ Error during malware analysis: {str(e)}\n\n"

    return Response(generate(), mimetype='text/event-stream')


# ---------------------------------------------------------------------------
# Android / APK analysis route — isolated subprocess + graceful errors
# ---------------------------------------------------------------------------
@app.route('/android-analysis', methods=['GET', 'POST'])
@login_required
def android_analysis():
    if request.method == 'POST':
        if 'apkfile' not in request.files:
            flash("❌ No file uploaded", "danger")
            return render_template(
                'android_analysis.html',
                os=get_os(), ip=get_lan_ip(),
                time=datetime.now().strftime("%H:%M:%S"),
            )
        file = request.files['apkfile']
        if file.filename == '':
            flash("⚠ No file selected", "warning")
            return render_template(
                'android_analysis.html',
                os=get_os(), ip=get_lan_ip(),
                time=datetime.now().strftime("%H:%M:%S"),
            )

        file.seek(0, os.SEEK_END)
        file_size = file.tell()
        file.seek(0)
        if file_size > MAX_FILE_SIZE:
            flash("❌ File size exceeds maximum allowed", "danger")
            return render_template(
                'android_analysis.html',
                os=get_os(), ip=get_lan_ip(),
                time=datetime.now().strftime("%H:%M:%S"),
            )

        if not (allowed_file(file.filename) and file.filename.lower().endswith('.apk')):
            flash("❌ Invalid file type. Please upload an .apk file.", "danger")
            return render_template(
                'android_analysis.html',
                os=get_os(), ip=get_lan_ip(),
                time=datetime.now().strftime("%H:%M:%S"),
            )

        filename = secure_filename(file.filename)
        file_path = os.path.join(UPLOADS, filename)
        try:
            file.save(file_path)
        except Exception as e:
            flash(f"❌ Failed to save APK: {e}", "danger")
            return render_template(
                'android_analysis.html',
                os=get_os(), ip=get_lan_ip(),
                time=datetime.now().strftime("%H:%M:%S"),
            )

        try:
            data = analyze_apk_isolated(file_path)

            try:
                os.remove(file_path)
            except Exception:
                pass

            if 'error' in data and data.get('error'):
                flash(f"❌ APK analysis failed: {data['error']}", "danger")
                app.logger.error(f"APK analysis error: {data['error']}")
                return render_template(
                    'android_analysis.html',
                    os=get_os(), ip=get_lan_ip(),
                    time=datetime.now().strftime("%H:%M:%S"),
                )

            result = data.get('result', 'Unknown')
            probability = data.get('probability', 0.0)
            permissions = data.get('permissions', [])
            top_apis = data.get('api_calls', [])
            total_permissions = data.get('total_permissions', len(permissions))
            total_api_calls = data.get('total_api_calls', 0)

            if probability < 30:
                risk_level, risk_color = "Low Risk", "green"
            elif probability < 70:
                risk_level, risk_color = "Medium Risk", "orange"
            else:
                risk_level, risk_color = "High Risk", "red"

            return render_template(
                "android_report.html",
                filename=filename,
                result=result,
                probability=probability,
                permissions=permissions,
                api_calls=top_apis,
                total_permissions=total_permissions,
                total_api_calls=total_api_calls,
                risk_level=risk_level,
                risk_color=risk_color,
                os=get_os(), ip=get_lan_ip(),
                time=datetime.now().strftime("%H:%M:%S"),
            )

        except Exception as e:
            try:
                if os.path.exists(file_path):
                    os.remove(file_path)
            except Exception:
                pass
            app.logger.error(f"APK analysis exception: {e}", exc_info=True)
            flash(f"❌ Error analyzing APK: {e}", "danger")
            return render_template(
                'android_analysis.html',
                os=get_os(), ip=get_lan_ip(),
                time=datetime.now().strftime("%H:%M:%S"),
            )

    return render_template(
        'android_analysis.html',
        os=get_os(), ip=get_lan_ip(),
        time=datetime.now().strftime("%H:%M:%S"),
    )


# ---------------------------------------------------------------------------
# Debug endpoint + about
# ---------------------------------------------------------------------------
@app.route('/debug-exe-upload', methods=['POST'])
@login_required
def debug_exe_upload():
    try:
        if 'scanfile' not in request.files:
            return jsonify({'error': 'No file uploaded'}), 400
        file = request.files['scanfile']
        result = {
            'filename': file.filename,
            'content_type': file.content_type,
            'size': 0,
            'extension': '',
            'is_allowed': False,
        }
        file.seek(0, os.SEEK_END)
        result['size'] = file.tell()
        file.seek(0)
        if '.' in file.filename:
            result['extension'] = file.filename.rsplit('.', 1)[1].lower()
        result['is_allowed'] = allowed_file(file.filename)

        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        temp_path = os.path.join('/tmp', f"debug_{timestamp}_{secure_filename(file.filename)}")
        file.save(temp_path)
        result['magic_type'] = magic.from_file(temp_path)
        os.remove(temp_path)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route("/about")
def about():
    return render_template("about.html")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == '__main__':
    app.config['UPLOAD_FOLDER'] = '/tmp/threadbox'
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    app.run(threaded=True, host='0.0.0.0', port=5005, debug=False)