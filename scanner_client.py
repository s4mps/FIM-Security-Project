"""
Scanner Client - Monitors files and sends encrypted reports
"""
import os
import hashlib
import json
import socket
import time
import uuid
from datetime import datetime
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from security_config import SERVER_IP, PORT, AES_KEY

# === SCANNER CONFIGURATION ===
# Get user's home directory
USER_HOME = os.path.expanduser("~")
COMMON_DIRECTORIES = {
    'documents': os.path.join(USER_HOME, 'Documents'),
    'desktop': os.path.join(USER_HOME, 'Desktop'),
    'downloads': os.path.join(USER_HOME, 'Downloads'),
}

MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024  # 100MB in bytes
SHOW_PROGRESS = True
UPDATE_INTERVAL_SECONDS = 2

class ScannerClient:
    """File integrity scanner with encrypted communication"""
    
    def __init__(self):
        self.server_ip = SERVER_IP
        self.server_port = PORT
        self.aes_key = AES_KEY
        self.nonce_cache = set()
        self.common_dirs = COMMON_DIRECTORIES
        self.max_file_size = MAX_FILE_SIZE_BYTES
        self.show_progress = SHOW_PROGRESS
        self.update_interval = UPDATE_INTERVAL_SECONDS
    
    def calculate_file_hash(self, filepath: str) -> str:
        """
        Calculate SHA-256 hash of file in 4KB chunks
        
        Args:
            filepath: Path to file
            
        Returns:
            SHA-256 hash as hex string
        """
        sha256 = hashlib.sha256()
        try:
            with open(filepath, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except:
            return None
    
    def expand_path(self, path: str) -> str:
        """
        Expand environment variables and user home directory
        
        Args:
            path: Path to expand
            
        Returns:
            Expanded path
        """
        path = os.path.expandvars(path)
        path = os.path.expanduser(path)
        return os.path.abspath(path)
    
    def encrypt_data(self, plaintext: str) -> dict:
        """
        Encrypt data using AES-256-CBC
        
        Args:
            plaintext: Data to encrypt
            
        Returns:
            Dictionary with ciphertext and IV
            
        Security: Uses unique IV for each encryption to prevent pattern analysis
        """
        try:
            # Generate random IV
            iv = os.urandom(16)
            cipher = Cipher(algorithms.AES(self.aes_key), modes.CBC(iv))
            encryptor = cipher.encryptor()
            padder = padding.PKCS7(128).padder()
            padded_data = padder.update(plaintext.encode()) + padder.finalize()
            ciphertext = encryptor.update(padded_data) + encryptor.finalize()
            
            return {
                'ciphertext': ciphertext.hex(),
                'iv': iv.hex()
            }
        except Exception as e:
            print(f"Encryption error: {e}")
            return None
    
    def create_secure_packet(self, data: dict, message_type: str) -> dict:
        """
        Create secure packet with anti-replay protection
        
        Args:
            data: Data to send
            message_type: Type of message
            
        Returns:
            Encrypted packet           
        Security: Includes nonce and timestamp to prevent replay attacks
        """
        nonce = str(uuid.uuid4())
        timestamp = datetime.now().isoformat()        
        packet = {
            'type': message_type,
            'nonce': nonce,
            'timestamp': timestamp,
            'data': data
        }        
        encrypted = self.encrypt_data(json.dumps(packet))
        return encrypted
    
    def send_packet(self, packet: dict) -> dict:
        """
        Send packet to server and receive response
        
        Args:
            packet: Packet to send
            
        Returns:
            Server response or None if error
        """
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(30)  # Increased timeout for large scans
                sock.connect((self.server_ip, self.server_port))
                sock.sendall(json.dumps(packet).encode())
                response = sock.recv(4096)
                if response:
                    return json.loads(response.decode())
        except Exception as e:
            print(f"Network error: {e}")
        return None
    
    def authenticate(self, username: str, password: str) -> bool:
        """
        Authenticate with server
        
        Args:
            username: Username
            password: Password
            
        Returns:
            True if authentication successful
        """
        print(f"Authenticating user: {username}")
        
        auth_data = {
            'username': username,
            'password': password
        }
        
        packet = self.create_secure_packet(auth_data, 'auth')
        if not packet:
            print("Failed to create auth packet")
            return False
        
        print("Sending authentication to server...")
        response = self.send_packet(packet)
        
        if response:
            if response.get('status') == 'success':
                print("✓ Authentication successful")
                return True
            else:
                print(f"✗ Authentication failed: {response.get('message', 'Unknown error')}")
        else:
            print("✗ No response from server")
        
        return False
    
    def scan_and_send(self, directory: str, username: str):
        """
        Scan directory and send results to server
        
        Args:
            directory: Directory to scan
            username: Authenticated username
        """
        if not os.path.exists(directory):
            print(f"✗ Error: Path does not exist: {directory}")
            return
        
        if not os.path.isdir(directory):
            print(f"✗ Error: Not a directory: {directory}")
            return
        
        print(f"\nStarting scan of: {directory}")
        file_hashes = {}
        total_files = 0
        scanned_files = 0
        skipped_files = 0
        
        try:
            print("Counting files...", end="", flush=True)
            for root, dirs, files in os.walk(directory):
                total_files += len(files)
            print(f" Found {total_files} files")
            
            if total_files == 0:
                print("No files found to scan.")
                return
            
            if total_files > 1000:
                print(f"Note: Large directory ({total_files} files)")
            start_time = time.time()
            last_update = start_time
            
            print("Calculating file hashes...")
            
            for root, dirs, files in os.walk(directory):
                for file in files:
                    filepath = os.path.join(root, file)
                    if file.startswith('.') or file.startswith('~$'):
                        scanned_files += 1
                        skipped_files += 1
                        continue
                    
                    try:
                        file_size = os.path.getsize(filepath)
                        if file_size > self.max_file_size:
                            scanned_files += 1
                            skipped_files += 1
                            continue
                        
                        relative_path = os.path.relpath(filepath, directory)
                        file_hash = self.calculate_file_hash(filepath)
                        
                        if file_hash:
                            file_hashes[relative_path] = file_hash
                        scanned_files += 1
                        if self.show_progress:
                            current_time = time.time()
                            if current_time - last_update > self.update_interval:
                                progress = (scanned_files / total_files) * 100
                                print(f"  Progress: {scanned_files}/{total_files} files ({progress:.1f}%)")
                                last_update = current_time
                                
                    except (PermissionError, OSError):
                        scanned_files += 1
                        skipped_files += 1
                    except Exception:
                        scanned_files += 1
                        skipped_files += 1
            
            elapsed_time = time.time() - start_time
            print(f"\n✓ Scan completed!")
            print(f"  Total files: {total_files}")
            print(f"  Hashed files: {len(file_hashes)}")
            print(f"  Skipped files: {skipped_files}")
            print(f"  Time: {elapsed_time:.2f} seconds")
            
            if len(file_hashes) == 0:
                print("No files could be processed.")
                return
            
        except Exception as e:
            print(f"Scan error: {e}")
            return
        scan_data = {
            'username': username,
            'directory': directory,
            'file_hashes': file_hashes,
            'total_files': total_files,
            'skipped_files': skipped_files,
            'scan_duration': elapsed_time
        }
        print("\nSending results to server...")
        packet = self.create_secure_packet(scan_data, 'scan')
        
        if packet:
            response = self.send_packet(packet)
            if response:
                print(f"Server: {response.get('message', 'No message')}")
                if 'changes_detected' in response:
                    changes = response['changes_detected']
                    if changes > 0:
                        print(f"⚠️  Changes detected: {changes}")
                    else:
                        print(f"✓ No changes detected")
            else:
                print("✗ No response from server")
        else:
            print("✗ Failed to create scan packet")
    
    def show_simple_menu(self):
        """Display simplified directory menu"""
        print("\n" + "="*50)
        print("SELECT DIRECTORY TO SCAN")
        print("="*50)
        print("Quick options:")
        menu_options = []
        option_number = 1
        if os.path.exists("test_files"):
            print(f"{option_number}. Test folder (test_files)")
            menu_options.append(("test_files", "test_files"))
            option_number += 1
        print(f"{option_number}. Current directory (.)")
        menu_options.append((".", "Current directory"))
        option_number += 1
        docs_path = self.common_dirs.get('documents')
        if docs_path and os.path.exists(docs_path):
            print(f"{option_number}. Documents folder")
            menu_options.append((docs_path, "Documents"))
            option_number += 1
        print(f"{option_number}. Enter custom path")
        menu_options.append(("custom", "Custom path"))
        
        print("\nYou can also enter any directory path directly")
        print("-"*50)
        
        return menu_options
    
    def run(self):
        """Run scanner client"""
        print("="*50)
        print("FILE INTEGRITY MONITOR - SCANNER")
        print("="*50)
        username = input("Username: ").strip()
        password = input("Password: ").strip()
    
        if not self.authenticate(username, password):
            print("\nAuthentication failed. Exiting.")
            return
        
        print("\n" + "="*50)
        print("READY TO SCAN")
        print("="*50)
        menu_options = self.show_simple_menu()
        
        while True:
            print("\n" + "-"*50)
            choice = input("Enter option number or directory path: ").strip()
            
            if choice.lower() == 'quit' or choice.lower() == 'exit':
                print("Goodbye!")
                break
            
            if choice.isdigit():
                choice_num = int(choice)
                if 1 <= choice_num <= len(menu_options):
                    path, description = menu_options[choice_num - 1]
                    
                    if path == "custom":
                        custom_path = input("Enter directory path: ").strip()
                        custom_path = custom_path.strip('"\'')
                        directory = self.expand_path(custom_path)
                    else:
                        directory = path
                        print(f"Selected: {description}")
                else:
                    print(f"Invalid option. Please enter 1-{len(menu_options)}")
                    continue
            else:
                choice = choice.strip('"\'')
                directory = self.expand_path(choice)
            
            if os.path.isdir(directory):
                self.scan_and_send(directory, username)
            else:
                print(f"Error: Directory not found: {directory}")
            
            print("\n" + "-"*50)
            another = input("Scan another directory? (y/n): ").strip().lower()
            if another != 'y':
                print("Goodbye!")
                break

if __name__ == "__main__":
    scanner = ScannerClient()
    scanner.run()