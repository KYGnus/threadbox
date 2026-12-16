# config.py
import os

USERNAME = "threadbox"
PASSWORD = "threadbox"
FULL_NAME = "Threadbox Admin"   # <-- add this line (optional, used for display)
SECRET_KEY = "clamNET_M271E18ML56789"
MAINDIR = "/tmp/threadbox"
UPLOADDIR = "/tmp/threadbox/uploads"
LOCAL_CVD_FILE = "daily.cvd"
SCAN_RESULTS = "/tmp/threadbox/scan_results"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

IOC_RULES = os.path.join(BASE_DIR, "ioc_rules")
YARA_RULES_DIR = os.path.join(IOC_RULES, "yara")
IOC_DATABASE = os.path.join(IOC_RULES, "ioc_database.json")
APP_RULES_DIR = os.path.join(BASE_DIR, "rules")

CAPA_SCAN = os.path.join(BASE_DIR, "capa", "capa")
FLOSS_SCAN = os.path.join(BASE_DIR, "floss", "floss")
MALDET = "/tmp/threadbox/maldet"

DB_CONFIG = {
    'host': 'localhost',
    'port': 3306,
    'user': 'koosha',
    'password': 'K102030k',
    'database': 'threadbox',
    'charset': 'utf8mb4',
    'autocommit': False
}

UPLOAD_FOLDER = UPLOADDIR
MAX_CONTENT_LENGTH = 100 * 1024 * 1024