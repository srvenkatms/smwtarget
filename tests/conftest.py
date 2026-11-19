import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "site"), str(ROOT / "scripts")]
os.environ.setdefault("HMI_SESSION_KEY", "unit-test-session-key-not-a-deployment-secret")
os.environ.setdefault("HMI_USERS", "{}")
