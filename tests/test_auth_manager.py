"""
Unit tests for auth_manager.py
"""
import pytest
from auth_manager import AuthManager

class TestAuthManager:
    """Test suite for AuthManager"""
    
    def setup_method(self):
        """Setup before each test"""
        self.auth = AuthManager()
        self.test_password = "SecurePassword123!"
        self.wrong_password = "WrongPassword456!"
    
    def test_hash_pwd_creates_hash(self):
        """Test that hash_pwd creates a hash"""
        # Act
        hashed = self.auth.hash_pwd(self.test_password)
        
        # Assert
        assert hashed is not None
        assert len(hashed) > 0
        assert hashed != self.test_password
        assert isinstance(hashed, str)
    
    def test_check_pwd_verifies_correct_password(self):
        """Test that check_pwd verifies correct password"""
        # Arrange
        hashed = self.auth.hash_pwd(self.test_password)
        
        # Act
        result = self.auth.check_pwd(self.test_password, hashed)
        
        # Assert
        assert result is True
    
    def test_check_pwd_rejects_wrong_password(self):
        """Test that check_pwd rejects wrong password"""
        # Arrange
        hashed = self.auth.hash_pwd(self.test_password)
        
        # Act
        result = self.auth.check_pwd(self.wrong_password, hashed)
        
        # Assert
        assert result is False
    
    def test_check_pwd_handles_empty_password(self):
        """Test check_pwd with empty password"""
        # Arrange
        hashed = self.auth.hash_pwd("")
        
        # Act & Assert
        assert self.auth.check_pwd("", hashed) is True
        assert self.auth.check_pwd("not_empty", hashed) is False
    
    def test_hash_pwd_creates_unique_hashes(self):
        """Test that hash_pwd creates unique hashes for same password"""
        # Act
        hash1 = self.auth.hash_pwd(self.test_password)
        hash2 = self.auth.hash_pwd(self.test_password)
        
        # Assert - bcrypt includes salt, so hashes should be different
        assert hash1 != hash2
    
    def test_check_pwd_handles_invalid_hash(self):
        """Test check_pwd with invalid hash format"""
        # Act & Assert
        assert self.auth.check_pwd(self.test_password, "invalid_hash") is False
        assert self.auth.check_pwd(self.test_password, "") is False
    
    def test_password_with_special_chars(self):
        """Test password with special characters"""
        # Arrange
        special_password = "P@ssw0rd! #$%^&*()"
        hashed = self.auth.hash_pwd(special_password)
        
        # Act & Assert
        assert self.auth.check_pwd(special_password, hashed) is True
        assert self.auth.check_pwd("different", hashed) is False
    
    def test_long_password(self):
        """Test with password at bcrypt length limit"""
        # Arrange - Use exactly 72 bytes (bcrypt maximum)
        long_password = "A" * 72
        hashed = self.auth.hash_pwd(long_password)
        
        # Act & Assert
        assert self.auth.check_pwd(long_password, hashed) is True
        
        # Also test that password is truncated properly (if your app does that)
        # or test that longer passwords are rejected/handled
        too_long = "A" * 73
        with pytest.raises(ValueError, match="password cannot be longer than 72 bytes"):
            self.auth.hash_pwd(too_long)
    
    @pytest.mark.parametrize("password", [
        "simple",
        "123456",
        "P@ssw0rd",
        "very_long_password_1234567890",
        "abc123!@#",
    ])
    def test_various_passwords(self, password):
        """Test various password formats"""
        hashed = self.auth.hash_pwd(password)
        assert self.auth.check_pwd(password, hashed) is True
        assert self.auth.check_pwd(password + "extra", hashed) is False