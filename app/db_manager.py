import pymysql
import pymysql.cursors
from datetime import datetime
import os
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class DatabaseManager:
    def __init__(self, db_config=None):
        if db_config is None:
            try:
                from config import DB_CONFIG
                self.db_config = DB_CONFIG
            except ImportError:
                self.db_config = {
                    'host': os.getenv('DB_HOST', 'localhost'),
                    'port': int(os.getenv('DB_PORT', 3306)),
                    'user': os.getenv('DB_USER', 'koosha'),
                    'password': os.getenv('DB_PASSWORD', 'K102030k'),
                    'database': os.getenv('DB_NAME', 'threadbox'),
                    'charset': os.getenv('DB_CHARSET', 'utf8mb4'),
                    'autocommit': os.getenv('DB_AUTOCOMMIT', 'False').lower() == 'true'
                }
        else:
            self.db_config = db_config

        self.connection = None
        self.connect()
        self.create_tables_if_not_exists()

    def connect(self):
        try:
            self.connection = pymysql.connect(
                host=self.db_config['host'],
                port=self.db_config['port'],
                user=self.db_config['user'],
                password=self.db_config['password'],
                database=self.db_config['database'],
                charset=self.db_config['charset'],
                autocommit=self.db_config.get('autocommit', False),
                cursorclass=pymysql.cursors.DictCursor
            )
            logger.info(
                f"✅ Connected to database: {self.db_config['database']} @ {self.db_config['host']}"
            )
            return True
        except pymysql.Error as e:
            logger.error(f"❌ Database connection error: {e}")
            return False

    def ensure_connection(self):
        try:
            if self.connection:
                self.connection.ping(reconnect=True)
            else:
                self.connect()
        except Exception:
            self.connect()

    def create_tables_if_not_exists(self):
        cursor = None
        try:
            self.ensure_connection()
            cursor = self.connection.cursor()

            # Audit: login attempts
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS login_attempts (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    username VARCHAR(80),
                    ip_address VARCHAR(45),
                    attempt_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    success BOOLEAN DEFAULT FALSE,
                    INDEX idx_username (username),
                    INDEX idx_time (attempt_time)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)

            # Scan history (keyed by username — no FK to users table)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    username VARCHAR(80),
                    scan_type VARCHAR(50),
                    file_name VARCHAR(255),
                    file_hash VARCHAR(64),
                    result VARCHAR(50),
                    scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    details TEXT,
                    INDEX idx_username (username),
                    INDEX idx_scan_time (scan_time)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """)

            self.connection.commit()
            logger.info("✅ Database tables created/verified successfully")

        except pymysql.Error as e:
            logger.error(f"❌ Error creating tables: {e}")
            if self.connection:
                self.connection.rollback()
        finally:
            if cursor:
                cursor.close()

    # ------------------------------------------------------------------
    # Audit helpers
    # ------------------------------------------------------------------

    def record_login_attempt(self, username, success, ip_address=None):
        cursor = None
        try:
            self.ensure_connection()
            cursor = self.connection.cursor()
            cursor.execute("""
                INSERT INTO login_attempts (username, ip_address, success)
                VALUES (%s, %s, %s)
            """, (username, ip_address, success))
            self.connection.commit()
        except pymysql.Error as e:
            logger.error(f"❌ Error recording login attempt: {e}")
            if self.connection:
                self.connection.rollback()
        finally:
            if cursor:
                cursor.close()

    # ------------------------------------------------------------------
    # Scan history
    # ------------------------------------------------------------------

    def log_scan(self, username, scan_type, file_name, file_hash, result, details=None):
        cursor = None
        try:
            self.ensure_connection()
            cursor = self.connection.cursor()
            cursor.execute("""
                INSERT INTO scan_history
                    (username, scan_type, file_name, file_hash, result, details, scan_time)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """, (username, scan_type, file_name, file_hash, result, details, datetime.now()))
            self.connection.commit()
            return True
        except pymysql.Error as e:
            logger.error(f"❌ Error logging scan: {e}")
            if self.connection:
                self.connection.rollback()
            return False
        finally:
            if cursor:
                cursor.close()

    def get_scan_history(self, username, limit=50):
        cursor = None
        try:
            self.ensure_connection()
            cursor = self.connection.cursor()
            cursor.execute("""
                SELECT id, scan_type, file_name, file_hash, result, details, scan_time
                FROM scan_history
                WHERE username = %s
                ORDER BY scan_time DESC
                LIMIT %s
            """, (username, limit))
            return cursor.fetchall()
        except pymysql.Error as e:
            logger.error(f"❌ Error fetching scan history: {e}")
            return []
        finally:
            if cursor:
                cursor.close()

    def execute_query(self, query, params=None):
        cursor = None
        try:
            self.ensure_connection()
            cursor = self.connection.cursor()
            cursor.execute(query, params or ())
            result = cursor.fetchall()
            self.connection.commit()
            return result
        except pymysql.Error as e:
            logger.error(f"❌ Query error: {e}")
            return None
        finally:
            if cursor:
                cursor.close()

    def close(self):
        if self.connection:
            self.connection.close()
            logger.info("Database connection closed")


db_manager = None


def get_db_manager():
    global db_manager
    if db_manager is None:
        db_manager = DatabaseManager()
    return db_manager