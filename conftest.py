import os
import sys

os.environ.setdefault("HARCH_API_KEYS", "test-key-1")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "api"))
sys.path.insert(0, HERE)
