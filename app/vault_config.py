import os
import hvac
import sys
import logging

# تنظیم لاگینگ
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# خواندن از محیط یا استفاده از مقادیر پیش‌فرض
VAULT_ADDR = os.getenv("VAULT_ADDR", "http://127.0.0.1:8200")  # تغییر به http
VAULT_TOKEN = os.getenv("VAULT_TOKEN")

# پیکربندی client با timeout
client = hvac.Client(
    url=VAULT_ADDR,
    token=VAULT_TOKEN,
    timeout=30  # اضافه کردن timeout
)

def get_secrets():
    """دریافت secrets از Vault با error handling"""
    secrets = {
        "username": "threadbox",
        "password": "1HGCM82633A123789",
        "secret_key": "threadbox_M271E18ML56789",
        # اضافه کردن تنظیمات دیتابیس
        "db_host": "localhost",
        "db_port": 3306,
        "db_user": "koosha",
        "db_password": "K102030k",
        "db_name": "threadbox",
        "db_charset": "utf8mb4"
    }
    
    # اگر توکن وجود ندارد
    if not VAULT_TOKEN:
        logger.warning("⚠️ VAULT_TOKEN not set. Using default secrets.")
        return secrets
    
    # بررسی اینکه client متصل است یا خیر
    if not client.is_authenticated():
        logger.warning("⚠️ Vault client not authenticated. Using default secrets.")
        logger.warning(f"   VAULT_ADDR: {VAULT_ADDR}")
        logger.warning(f"   VAULT_TOKEN: {'*' * 10 if VAULT_TOKEN else 'NOT SET'}")
        return secrets
    
    try:
        # تلاش برای خواندن سکرت
        response = client.secrets.kv.v2.read_secret_version(
            path="threadbox",
            raise_on_deleted_version=False
        )
        
        vault_secrets = response["data"]["data"]
        logger.info("✅ Successfully loaded secrets from Vault")
        
        # به‌روزرسانی با مقادیر Vault
        secrets.update(vault_secrets)
        return secrets
        
    except hvac.exceptions.InvalidPath:
        logger.warning("⚠️ Secret path 'threadbox' not found in Vault. Using default secrets.")
        return secrets
        
    except hvac.exceptions.Forbidden:
        logger.warning("⚠️ Access forbidden to 'threadbox' path. Check your token permissions.")
        return secrets
        
    except hvac.exceptions.VaultError as e:
        logger.error(f"❌ Vault error: {e}")
        return secrets
        
    except Exception as e:
        logger.error(f"❌ Unexpected error reading from Vault: {e}")
        return secrets


def get_db_config():
    """دریافت تنظیمات دیتابیس از Vault"""
    secrets = get_secrets()
    return {
        'host': secrets.get('db_host', 'localhost'),
        'port': int(secrets.get('db_port', 3306)),
        'user': secrets.get('db_user', 'koosha'),
        'password': secrets.get('db_password', 'K102030k'),
        'database': secrets.get('db_name', 'threadbox'),
        'charset': secrets.get('db_charset', 'utf8mb4'),
        'autocommit': False
    }


# تابع تست اتصال
def test_vault_connection():
    """تست اتصال به Vault قبل از استفاده"""
    try:
        if client.is_authenticated():
            print("✅ Vault connection successful")
            return True
        else:
            print("❌ Vault connection failed - not authenticated")
            print(f"   Address: {VAULT_ADDR}")
            print(f"   Token set: {'Yes' if VAULT_TOKEN else 'No'}")
            return False
    except Exception as e:
        print(f"❌ Vault connection error: {e}")
        return False


# اجرای تست در هنگام import (اختیاری)
if __name__ == "__main__":
    test_vault_connection()