"""
Test Configuration - Separate config for testing
"""
import os
import tempfile

# Test database path (in memory for speed)
TEST_DB_PATH = ":memory:"  # Or tempfile.mktemp(suffix='.db')

# Test AES key (different from production)
TEST_AES_KEY = b"test_key_32_bytes_1234567890abc"  # 32 bytes

# Test server config
TEST_SERVER_PORT = 9998  # Different from production port

# Test directories
TEST_DIR = tempfile.mkdtemp(prefix="fim_test_")
TEST_FILES_DIR = os.path.join(TEST_DIR, "test_files")

# Create test directory
os.makedirs(TEST_FILES_DIR, exist_ok=True)