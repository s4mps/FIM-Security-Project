"""
Unit tests for scanner_client.py
"""
import pytest
import os
import json
import tempfile
import hashlib
from unittest.mock import Mock, patch, MagicMock
from scanner_client import ScannerClient
from security_config import AES_KEY

class TestScannerClient:
    """Test suite for ScannerClient"""
    
    def setup_method(self):
        """Setup before each test"""
        self.scanner = ScannerClient()
        
        # Create test directory with files
        self.test_dir = tempfile.mkdtemp(prefix="fim_test_")
        
        # Create test files
        self.file1 = os.path.join(self.test_dir, "test1.txt")
        self.file2 = os.path.join(self.test_dir, "test2.txt")
        
        with open(self.file1, "w") as f:
            f.write("Hello World")
        
        with open(self.file2, "w") as f:
            f.write("Test Content 123")
    
    def teardown_method(self):
        """Cleanup after each test"""
        import shutil
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
    
    def test_calculate_file_hash_valid(self):
        """Test calculating hash for valid file"""
        # Act
        hash_result = self.scanner.calculate_file_hash(self.file1)
        
        # Assert
        assert hash_result is not None
        assert len(hash_result) == 64  # SHA-256 hex length
        assert isinstance(hash_result, str)
        
        # Verify hash is correct
        with open(self.file1, "rb") as f:
            expected_hash = hashlib.sha256(f.read()).hexdigest()
        
        assert hash_result == expected_hash
    
    def test_calculate_file_hash_nonexistent(self):
        """Test calculating hash for non-existent file"""
        # Act
        hash_result = self.scanner.calculate_file_hash("/nonexistent/file.txt")
        
        # Assert
        assert hash_result is None
    
    def test_calculate_file_hash_empty(self):
        """Test calculating hash for empty file"""
        # Arrange
        empty_file = os.path.join(self.test_dir, "empty.txt")
        with open(empty_file, "w") as f:
            pass  # Empty file
        
        # Act
        hash_result = self.scanner.calculate_file_hash(empty_file)
        
        # Assert
        assert hash_result is not None
        assert len(hash_result) == 64
        
        # SHA-256 of empty string
        expected = hashlib.sha256(b"").hexdigest()
        assert hash_result == expected
    
    def test_encrypt_decrypt_roundtrip(self):
        """Test encrypt and decrypt roundtrip"""
        # Arrange
        test_message = "This is a secret message"
        
        # Act - Encrypt
        encrypted = self.scanner.encrypt_data(test_message)
        
        # Assert encryption worked
        assert encrypted is not None
        assert 'ciphertext' in encrypted
        assert 'iv' in encrypted
        assert len(encrypted['ciphertext']) > 0
        assert len(encrypted['iv']) > 0
        
        # Act - Decrypt (simulating server side)
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding
        
        ciphertext = bytes.fromhex(encrypted['ciphertext'])
        iv = bytes.fromhex(encrypted['iv'])
        
        cipher = Cipher(algorithms.AES(AES_KEY), modes.CBC(iv))
        decryptor = cipher.decryptor()
        
        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        
        unpadder = padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
        
        decrypted_message = plaintext.decode('utf-8')
        
        # Assert
        assert decrypted_message == test_message
    
    def test_create_secure_packet(self):
        """Test creating secure packet"""
        # Arrange
        test_data = {"key": "value", "number": 123}
        
        # Act
        encrypted_packet = self.scanner.create_secure_packet(test_data, "test_type")
        
        # Assert
        assert encrypted_packet is not None
        assert 'ciphertext' in encrypted_packet
        assert 'iv' in encrypted_packet
    
    @patch('scanner_client.socket.socket')
    def test_send_packet_success(self, mock_socket):
        """Test sending packet successfully"""
        # Arrange
        mock_socket_instance = MagicMock()
        mock_socket.return_value.__enter__.return_value = mock_socket_instance
        
        test_response = {'status': 'success', 'message': 'OK'}
        mock_socket_instance.recv.return_value = json.dumps(test_response).encode()
        
        test_packet = {'ciphertext': 'test', 'iv': 'test'}
        
        # Act
        response = self.scanner.send_packet(test_packet)
        
        # Assert
        assert response == test_response
        mock_socket_instance.connect.assert_called_once()
        mock_socket_instance.sendall.assert_called_once()
        mock_socket_instance.recv.assert_called_once()
    
    @patch('scanner_client.socket.socket')
    def test_send_packet_timeout(self, mock_socket):
        """Test sending packet with timeout"""
        # Arrange
        mock_socket_instance = MagicMock()
        mock_socket.return_value.__enter__.return_value = mock_socket_instance
        mock_socket_instance.connect.side_effect = Exception("Connection timeout")
        
        test_packet = {'ciphertext': 'test', 'iv': 'test'}
        
        # Act
        response = self.scanner.send_packet(test_packet)
        
        # Assert
        assert response is None
    
    def test_expand_path_home_directory(self):
        """Test expanding home directory path"""
        # Act
        expanded = self.scanner.expand_path("~/test")
        
        # Assert
        assert expanded.startswith(os.path.expanduser("~"))
        assert expanded.endswith("/test") or expanded.endswith("\\test")
    
    def test_expand_path_environment_variable(self):
        """Test expanding environment variables"""
        # Skip if not Windows
        import platform
        if platform.system() == 'Windows':
            # Act
            expanded = self.scanner.expand_path("%USERPROFILE%\\test")
            
            # Assert
            assert "test" in expanded
            assert os.environ["USERPROFILE"] in expanded
    
    def test_expand_path_absolute(self):
        """Test expanding absolute path"""
        # Arrange
        test_path = "/absolute/path/test.txt"
        
        # Act
        expanded = self.scanner.expand_path(test_path)
        
        # Assert
        assert os.path.isabs(expanded)
    
    def test_scan_directory(self):
        """Test scanning directory for files"""
        # Create a subdirectory
        subdir = os.path.join(self.test_dir, "subfolder")
        os.makedirs(subdir)
        
        file3 = os.path.join(subdir, "test3.txt")
        with open(file3, "w") as f:
            f.write("Nested file")
        
        # Mock the calculate_file_hash method
        with patch.object(self.scanner, 'calculate_file_hash') as mock_hash:
            mock_hash.return_value = "mock_hash_value"
            
            # Act
            result = self.scanner.scan_and_send(self.test_dir, "testuser")
            
            # Assert
            # scan_and_send returns None, but we can check it didn't crash
            assert result is None
            
            # Verify hash was called for each file
            assert mock_hash.call_count == 3
    
    def test_scan_directory_nonexistent(self):
        """Test scanning non-existent directory"""
        # Act
        result = self.scanner.scan_and_send("/nonexistent/directory", "testuser")
        
        # Assert
        assert result is None  # Should handle gracefully
    
    @patch.object(ScannerClient, 'authenticate')
    @patch.object(ScannerClient, 'scan_and_send')
    def test_run_method(self, mock_scan, mock_auth):
        """Test the run method"""
        # Arrange
        mock_auth.return_value = True
        
        # Mock input
        with patch('builtins.input') as mock_input:
            mock_input.side_effect = [
                "testuser",  # username
                "testpass",  # password
                ".",         # directory
                "n"          # another? n
            ]
            
            # Act
            self.scanner.run()
            
            # Assert
            mock_auth.assert_called_once_with("testuser", "testpass")
            
            # Check scan_and_send was called once
            mock_scan.assert_called_once()
            
            # Verify it was called with username "testuser"
            # (directory might be "." or absolute path)
            args, kwargs = mock_scan.call_args
            assert args[1] == "testuser"  # username is second argument