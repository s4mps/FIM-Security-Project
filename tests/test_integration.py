"""
Integration tests for the complete FIM system
"""
import pytest
import os
import tempfile
import threading
import time
import hashlib
from auth_manager import AuthManager
from database_manager import DatabaseManager
from scanner_client import ScannerClient

class TestFIMIntegration:
    """Integration tests for the complete system"""
    
    def setup_method(self):
        """Setup before each test"""
        # Create test database
        self.test_db = tempfile.mktemp(suffix='.db')
        self.db = DatabaseManager(self.test_db)
        self.auth = AuthManager()
        
        # Create test user
        self.test_user = "integration_user"
        self.test_password = "integration_pass123"
        self.db.add_user(self.test_user, self.test_password, self.auth)
        
        # Create test directory with files
        self.test_dir = tempfile.mkdtemp(prefix="fim_integration_")
        
        self.file1 = os.path.join(self.test_dir, "document.txt")
        self.file2 = os.path.join(self.test_dir, "data.csv")
        
        with open(self.file1, "w") as f:
            f.write("Original content")
        
        with open(self.file2, "w") as f:
            f.write("Initial data")
    
    def teardown_method(self):
        """Cleanup after each test"""
        self.db.close()
        if os.path.exists(self.test_db):
            os.remove(self.test_db)
        
        import shutil
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
    
    def test_end_to_end_file_monitoring(self):
        """Test complete file monitoring workflow"""
        # Test 1: Initial scan (files should be marked as added)
        hashes = {}
        
        scanner = ScannerClient()
        # Mock scanner methods for integration test
        scanner.calculate_file_hash = lambda x: hashlib.sha256(
            open(x, 'rb').read()
        ).hexdigest()
        
        # Simulate first scan
        file_hashes = {}
        for root, dirs, files in os.walk(self.test_dir):
            for file in files:
                filepath = os.path.join(root, file)
                relative = os.path.relpath(filepath, self.test_dir)
                file_hashes[relative] = scanner.calculate_file_hash(filepath)
        
        # Log to database
        for filename, file_hash in file_hashes.items():
            self.db.log_file_event(self.test_user, filename, file_hash, "added")
        
        # Verify logs
        logs = self.db.cursor.execute(
            "SELECT filename, status FROM audit_logs WHERE username = ?",
            (self.test_user,)
        ).fetchall()
        
        assert len(logs) == 2
        assert all(log[1] == "added" for log in logs)
        
        # Test 2: File modification detection
        # Modify a file
        with open(self.file1, "w") as f:
            f.write("Modified content")
        
        # Calculate new hash
        new_hash = scanner.calculate_file_hash(self.file1)
        
        # Check against baseline
        baseline = self.db.get_baseline_hash("document.txt", self.test_user)
        
        # Should detect change
        assert baseline != new_hash
        
        # Log the change
        self.db.log_file_event(self.test_user, "document.txt", new_hash, "changed")
        
        # Verify change was logged
        changed_log = self.db.cursor.execute(
            "SELECT status FROM audit_logs WHERE filename = ? AND username = ? ORDER BY id DESC LIMIT 1",
            ("document.txt", self.test_user)
        ).fetchone()
        
        assert changed_log[0] == "changed"
    
    def test_hash_chain_integrity_through_changes(self):
        """Test hash chain remains intact through multiple changes"""
        # Create multiple file events
        for i in range(5):
            filename = f"file{i}.txt"
            filehash = f"hash{i}" * 10  # Mock hash
            self.db.log_file_event(self.test_user, filename, filehash, "added")
        
        # Verify chain integrity
        assert self.db.verify_database_integrity() is True
        
        # Add more events
        for i in range(5, 10):
            filename = f"file{i}.txt"
            filehash = f"hash{i}" * 10
            self.db.log_file_event(self.test_user, filename, filehash, "unchanged")
        
        # Chain should still be valid
        assert self.db.verify_database_integrity() is True
    
    def test_user_isolation(self):
        """Test that users have separate audit trails"""
        # Create second user
        user2 = "user2"
        self.db.add_user(user2, "pass2", self.auth)
        
        # Both users log events
        self.db.log_file_event(self.test_user, "user1_file.txt", "hash1", "added")
        self.db.log_file_event(user2, "user2_file.txt", "hash2", "added")
        
        # Verify each user only sees their own events
        user1_logs = self.db.cursor.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE username = ?",
            (self.test_user,)
        ).fetchone()[0]
        
        user2_logs = self.db.cursor.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE username = ?",
            (user2,)
        ).fetchone()[0]
        
        assert user1_logs == 1
        assert user2_logs == 1
        
        # Verify baseline hashes are user-specific
        assert self.db.get_baseline_hash("user1_file.txt", self.test_user) == "hash1"
        assert self.db.get_baseline_hash("user1_file.txt", user2) is None
        assert self.db.get_baseline_hash("user2_file.txt", user2) == "hash2"