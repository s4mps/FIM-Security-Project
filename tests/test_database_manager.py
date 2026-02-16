"""
Unit tests for database_manager.py
"""
import pytest
import os
import tempfile
import sqlite3
from datetime import datetime
from auth_manager import AuthManager
from database_manager import DatabaseManager

class TestDatabaseManager:
    """Test suite for DatabaseManager"""
    
    def setup_method(self):
        """Setup before each test"""
        self.test_db = tempfile.mktemp(suffix='.db')
        self.db = DatabaseManager(self.test_db)
        self.auth = AuthManager()
        
        # Test data
        self.test_user = "testuser"
        self.test_password = "testpass123"
        self.test_filename = "test.txt"
        self.test_filehash = "a" * 64  # Mock SHA-256 hash
    
    def teardown_method(self):
        """Cleanup after each test"""
        self.db.close()
        if os.path.exists(self.test_db):
            os.remove(self.test_db)
    
    def test_database_initialization(self):
        """Test database tables are created"""
        # Act - Check tables exist
        self.db.cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [row[0] for row in self.db.cursor.fetchall()]
        
        # Assert
        assert 'users' in tables
        assert 'audit_logs' in tables
    
    def test_add_user_success(self):
        """Test adding a new user"""
        # Act
        result = self.db.add_user(self.test_user, self.test_password, self.auth)
        
        # Assert
        assert result is True
        
        # Verify user exists
        self.db.cursor.execute("SELECT * FROM users WHERE username = ?", (self.test_user,))
        user = self.db.cursor.fetchone()
        assert user is not None
        assert user[1] == self.test_user  # username
        assert user[2] is not None  # password_hash
    
    def test_add_user_duplicate(self):
        """Test adding duplicate user"""
        # Arrange
        self.db.add_user(self.test_user, self.test_password, self.auth)
        
        # Act
        result = self.db.add_user(self.test_user, "anotherpass", self.auth)
        
        # Assert
        assert result is False  # Should fail due to UNIQUE constraint
    
    def test_verify_user_correct(self):
        """Test verifying correct credentials"""
        # Arrange
        self.db.add_user(self.test_user, self.test_password, self.auth)
        
        # Act
        result = self.db.verify_user(self.test_user, self.test_password, self.auth)
        
        # Assert
        assert result is True
    
    def test_verify_user_wrong_password(self):
        """Test verifying wrong password"""
        # Arrange
        self.db.add_user(self.test_user, self.test_password, self.auth)
        
        # Act
        result = self.db.verify_user(self.test_user, "wrongpass", self.auth)
        
        # Assert
        assert result is False
    
    def test_verify_user_nonexistent(self):
        """Test verifying non-existent user"""
        # Act
        result = self.db.verify_user("nonexistent", self.test_password, self.auth)
        
        # Assert
        assert result is False
    
    def test_log_file_event_first_entry(self):
        """Test logging first file event (no previous hash)"""
        # Act
        result = self.db.log_file_event(
            self.test_user, 
            self.test_filename, 
            self.test_filehash, 
            "added"
        )
        
        # Assert
        assert result is True
        
        # Verify log entry
        self.db.cursor.execute("SELECT * FROM audit_logs")
        log = self.db.cursor.fetchone()
        
        assert log is not None
        assert log[2] == self.test_user  # username
        assert log[3] == self.test_filename  # filename
        assert log[4] == self.test_filehash  # file_hash
        assert log[5] is None  # previous_row_hash (first entry)
        assert log[6] is not None  # current_row_hash
        assert log[7] == "added"  # status
    
    def test_log_file_event_hash_chain(self):
        """Test hash chain across multiple entries"""
        # Arrange - Add first entry
        self.db.log_file_event(self.test_user, "file1.txt", "hash1", "added")
        
        # Get first entry's hash
        self.db.cursor.execute("SELECT current_row_hash FROM audit_logs")
        first_hash = self.db.cursor.fetchone()[0]
        
        # Act - Add second entry
        result = self.db.log_file_event(self.test_user, "file2.txt", "hash2", "unchanged")
        
        # Assert
        assert result is True
        
        # Verify second entry references first hash
        self.db.cursor.execute(
            "SELECT previous_row_hash, current_row_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
        )
        prev_hash, current_hash = self.db.cursor.fetchone()
        
        assert prev_hash == first_hash
        assert current_hash is not None
        assert current_hash != first_hash
    
    def test_get_last_row_hash(self):
        """Test getting last row hash"""
        # Arrange
        self.db.log_file_event(self.test_user, "file1.txt", "hash1", "added")
        self.db.cursor.execute("SELECT current_row_hash FROM audit_logs")
        expected_hash = self.db.cursor.fetchone()[0]
        
        # Act
        result = self.db.get_last_row_hash(self.test_user)
        
        # Assert
        assert result == expected_hash
    
    def test_get_last_row_hash_no_entries(self):
        """Test getting last row hash when no entries exist"""
        # Act
        result = self.db.get_last_row_hash(self.test_user)
        
        # Assert
        assert result is None
    
    def test_get_baseline_hash(self):
        """Test getting baseline hash for a file"""
        # Arrange
        self.db.log_file_event(self.test_user, self.test_filename, self.test_filehash, "added")
        
        # Act
        result = self.db.get_baseline_hash(self.test_filename, self.test_user)
        
        # Assert
        assert result == self.test_filehash
    
    def test_get_baseline_hash_nonexistent(self):
        """Test getting baseline hash for non-existent file"""
        # Act
        result = self.db.get_baseline_hash("nonexistent.txt", self.test_user)
        
        # Assert
        assert result is None
    
    def test_verify_database_integrity_empty(self):
        """Test integrity verification on empty database"""
        # Act
        result = self.db.verify_database_integrity()
        
        # Assert
        assert result is True
    
    def test_verify_database_integrity_valid(self):
        """Test integrity verification on valid chain"""
        # Arrange - Create valid chain
        self.db.log_file_event(self.test_user, "file1.txt", "hash1", "added")
        self.db.log_file_event(self.test_user, "file2.txt", "hash2", "changed")
        
        # Act
        result = self.db.verify_database_integrity()
        
        # Assert
        assert result is True
    
    def test_verify_database_integrity_tampered(self):
        """Test integrity verification detects tampering"""
        # Arrange - Create valid chain
        self.db.log_file_event(self.test_user, "file1.txt", "hash1", "added")
        self.db.log_file_event(self.test_user, "file2.txt", "hash2", "changed")
        
        # Tamper with database manually
        self.db.cursor.execute(
            "UPDATE audit_logs SET file_hash = 'tampered' WHERE filename = 'file1.txt'"
        )
        self.db.conn.commit()
        
        # Act
        result = self.db.verify_database_integrity()
        
        # Assert
        assert result is False
    
    def test_multiple_users_separate_chains(self):
        """Test that different users' entries form a single global chain"""
        # Arrange
        user2 = "user2"
        
        # Act - Add entries for both users
        self.db.log_file_event(self.test_user, "file1.txt", "hash1", "added")
        self.db.log_file_event(user2, "file2.txt", "hash2", "added")
        
        # Assert - Should form a single global chain
        assert self.db.verify_database_integrity() is True
        
        # Check global last hash
        global_last_hash = self.db.get_last_row_hash()  # No parameter = global
        assert global_last_hash is not None
        
        # Check user-specific last hashes
        user1_last = self.db.get_last_row_hash(self.test_user)
        user2_last = self.db.get_last_row_hash(user2)
        
        # user2_last should equal global_last_hash (user2 was last entry)
        assert user2_last == global_last_hash
        
        # user1_last should be different (it's user1's entry hash, not the chain hash)
        assert user1_last is not None
        assert user1_last != global_last_hash