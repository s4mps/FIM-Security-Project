"""
Unit tests for auditor_server.py
"""
import pytest
import json
from unittest.mock import Mock, patch, MagicMock
from auditor_server import AuditorServer
from security_config import AES_KEY

class TestAuditorServer:
    """Test suite for AuditorServer"""
    
    def setup_method(self):
        """Setup before each test"""
        with patch('auditor_server.tk.Tk'):
            with patch('auditor_server.DatabaseManager'):
                with patch('auditor_server.AuthManager'):
                    self.server = AuditorServer()
                    self.server.start_server = Mock()
    
    def test_decrypt_data_valid(self):
        """Test decrypting valid data"""
        test_message = "Test message"
        
        # Encrypt a message first (using same logic as scanner)
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding
        import os
        
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(AES_KEY), modes.CBC(iv))
        encryptor = cipher.encryptor()
        
        padder = padding.PKCS7(128).padder()
        padded_data = padder.update(test_message.encode()) + padder.finalize()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()
        
        encrypted_data = {
            'ciphertext': ciphertext.hex(),
            'iv': iv.hex()
        }
        decrypted = self.server.decrypt_data(encrypted_data)
        assert decrypted == test_message
    
    def test_decrypt_data_invalid(self):
        """Test decrypting invalid data"""
        invalid_data = {
            'ciphertext': 'invalid',
            'iv': 'invalid'
        }       
        decrypted = self.server.decrypt_data(invalid_data)       
        assert decrypted is None
    
    def test_check_replay_attack_fresh(self):
        """Test replay attack check with fresh nonce"""
        test_packet = {
            'nonce': 'new-nonce-123',
            'timestamp': '2024-01-01T12:00:00'
        }        
        from datetime import datetime
        with patch('auditor_server.datetime') as mock_datetime:
            mock_datetime.now.return_value = datetime(2024, 1, 1, 12, 1, 0)  # 1 minute later
            mock_datetime.fromisoformat.return_value = datetime(2024, 1, 1, 12, 0, 0)
            result = self.server.check_replay_attack(test_packet, "testuser")
            assert result is False
    
    def test_check_replay_attack_duplicate_nonce(self):
        """Test replay attack detection with duplicate nonce"""
        test_packet = {
            'nonce': 'duplicate-nonce',
            'timestamp': '2024-01-01T12:00:00'
        }
        
        # Add nonce to cache first
        self.server.nonce_cache["testuser"] = {"duplicate-nonce"}
        result = self.server.check_replay_attack(test_packet, "testuser")
        assert result is True
    
    def test_check_replay_attack_stale_timestamp(self):
        """Test replay attack detection with stale timestamp"""
        test_packet = {
            'nonce': 'new-nonce',
            'timestamp': '2024-01-01T11:00:00'  # 1 hour old
        }        
        from datetime import datetime, timedelta
        with patch('auditor_server.datetime') as mock_datetime:
            mock_datetime.now.return_value = datetime(2024, 1, 1, 12, 10, 0)  # 70 minutes later
            mock_datetime.fromisoformat.return_value = datetime(2024, 1, 1, 11, 0, 0)
            result = self.server.check_replay_attack(test_packet, "testuser")
            assert result is True    
    @patch('auditor_server.DatabaseManager')
    @patch('auditor_server.AuthManager')
    def test_handle_auth_success(self, mock_auth, mock_db):
        """Test successful authentication handling"""
        mock_db_instance = MagicMock()
        mock_db.return_value = mock_db_instance
        mock_db_instance.verify_user.return_value = True
        test_packet = {
            'data': {
                'username': 'testuser',
                'password': 'testpass'
            },
            'nonce': 'test-nonce',
            'timestamp': '2024-01-01T12:00:00'
        }        
        test_address = ('127.0.0.1', 12345)
        self.server.check_replay_attack = Mock(return_value=False)
        result = self.server.handle_auth(test_packet, test_address)
        assert result['status'] == 'success'
        mock_db_instance.verify_user.assert_called_once()
    
    def test_log_alert(self):
        """Test logging alerts"""
        self.server.alert_text = MagicMock()
        self.server.alert_counter = 0
        self.server.alert_count = MagicMock() 
        self.server.log_alert("Test message", "INFO")
        self.server.alert_text.insert.assert_called_once()
        assert self.server.alert_counter == 1
        self.server.alert_count.config.assert_called_once_with(text="1")