"""
Database Manager - SQLite with Immutable Hash Chain for tamper detection
"""
import sqlite3
import hashlib
from datetime import datetime
from typing import Optional

class DatabaseManager:
    """Manages SQLite database with hash chain for audit integrity"""
    
    def __init__(self, db_path: str = "fim.db"):
        """
        Initialize database
        
        Args:
            db_path: Path to SQLite database file
            
        Note: Each thread should create its own instance
        """
        self.db_path = db_path
        # Use check_same_thread=False to allow connections from different threads
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.cursor = self.conn.cursor()
        self._create_tables()
    
    def _create_tables(self):
        """Create database tables if they don't exist"""
        # Users table
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)
        
        # Audit logs with hash chain
        self.cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT NOT NULL,
                filename TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                previous_row_hash TEXT,
                current_row_hash TEXT,
                status TEXT DEFAULT 'unchanged'
            )
        """)
        self.conn.commit()
    
    def add_user(self, username: str, password: str, auth_manager) -> bool:
        """
        Add new user to system
        
        Args:
            username: Username
            password: Plain text password
            auth_manager: AuthManager instance
            
        Returns:
            True if successful, False otherwise
        """
        try:
            hashed_password = auth_manager.hash_pwd(password)
            self.cursor.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, hashed_password)
            )
            self.conn.commit()
            print(f"[DEBUG] User '{username}' added successfully")
            return True
        except sqlite3.IntegrityError as e:
            print(f"[DEBUG] User '{username}' already exists: {e}")
            return False
        except Exception as e:
            print(f"[DEBUG] Error adding user: {e}")
            return False
    
    def verify_user(self, username: str, password: str, auth_manager) -> bool:
        """
        Verify user credentials
        
        Args:
            username: Username to verify
            password: Password to verify
            auth_manager: AuthManager instance
            
        Returns:
            True if credentials valid, False otherwise
        """
        try:
            self.cursor.execute(
                "SELECT password_hash FROM users WHERE username = ?",
                (username,)
            )
            result = self.cursor.fetchone()
            
            if result:
                stored_hash = result[0]
                print(f"[DEBUG] Verifying password for user: {username}")
                # Don't print full hash for security, just first few chars
                print(f"[DEBUG] Stored hash starts with: {stored_hash[:10]}...")
                is_valid = auth_manager.check_pwd(password, stored_hash)
                print(f"[DEBUG] Password valid: {is_valid}")
                return is_valid
            else:
                print(f"[DEBUG] User '{username}' not found in database")
                return False
        except Exception as e:
            print(f"[DEBUG] Error verifying user: {e}")
            return False
    
    def get_last_row_hash(self, username: str = None) -> Optional[str]:
        """
        Get hash of last row (for a user if specified, otherwise global last)
        
        Args:
            username: Optional username to filter by
            
        Returns:
            Hash of last row or None if no rows
        """
        if username:
            # Get last hash for specific user
            self.cursor.execute("""
                SELECT current_row_hash 
                FROM audit_logs 
                WHERE username = ? 
                ORDER BY id DESC 
                LIMIT 1
            """, (username,))
        else:
            # Get global last hash (for hash chain)
            self.cursor.execute("""
                SELECT current_row_hash 
                FROM audit_logs 
                ORDER BY id DESC 
                LIMIT 1
            """)
        
        result = self.cursor.fetchone()
        return result[0] if result else None

    def log_file_event(self, username: str, filename: str, 
                    file_hash: str, status: str = "unchanged") -> bool:
        """
        Log file event with hash chain        
        Args:
            username: User who performed scan
            filename: File scanned
            file_hash: SHA-256 hash of file
            status: Change status            
        Returns:
            True if logged successfully           
        Security: Each row includes hash of previous row for immutability
        """
        timestamp = datetime.now().isoformat()        
        # Get previous hash from ANY user (global chain)
        previous_hash = self.get_last_row_hash()  # No username = global last        
        # Create data string for hashing
        data_to_hash = f"{timestamp}{username}{filename}{file_hash}{previous_hash or ''}"
        current_hash = hashlib.sha256(data_to_hash.encode()).hexdigest()
        
        try:
            self.cursor.execute("""
                INSERT INTO audit_logs 
                (timestamp, username, filename, file_hash, previous_row_hash, current_row_hash, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (timestamp, username, filename, file_hash, previous_hash, current_hash, status))
            self.conn.commit()
            print(f"[DEBUG] Logged event: {filename} - {status}")
            return True
        except Exception as e:
            print(f"[DEBUG] Error logging event: {e}")
            return False
    
    def verify_database_integrity(self) -> bool:
        """
        Verify integrity of entire hash chain        
        Returns:
            True if chain intact, False if tampering detected           
        Security: Recalculates all hashes to detect any modifications        """
        try:
            self.cursor.execute("""
                SELECT id, timestamp, username, filename, file_hash, 
                       previous_row_hash, current_row_hash
                FROM audit_logs 
                ORDER BY id ASC
            """)
            rows = self.cursor.fetchall()            
            if not rows:
                print("[DEBUG] No audit logs found - database empty")
                return True  # Empty database is valid            
            previous_hash = None
            valid_count = 0            
            for row in rows:
                # Reconstruct data for hashing
                data_to_hash = f"{row[1]}{row[2]}{row[3]}{row[4]}{previous_hash or ''}"
                calculated_hash = hashlib.sha256(data_to_hash.encode()).hexdigest()                
                # Compare with stored hash
                if calculated_hash != row[6]:
                    print(f"[DEBUG] Tampering detected at row ID {row[0]}")
                    print(f"[DEBUG] Expected: {calculated_hash}")
                    print(f"[DEBUG] Actual: {row[6]}")
                    return False                
                previous_hash = calculated_hash
                valid_count += 1            
            print(f"[DEBUG] Hash chain verified: {valid_count} entries valid")
            return True
        except Exception as e:
            print(f"[DEBUG] Integrity check error: {e}")
            return False
    
    def get_baseline_hash(self, filename: str, username: str) -> Optional[str]:
        """
        Get baseline hash for a file
        
        Args:
            filename: Filename
            username: Username
            
        Returns:
            Most recent hash or None if not found
        """
        self.cursor.execute("""
            SELECT file_hash 
            FROM audit_logs 
            WHERE filename = ? AND username = ? 
            ORDER BY id DESC 
            LIMIT 1
        """, (filename, username))
        result = self.cursor.fetchone()
        if result:
            print(f"[DEBUG] Found baseline for {filename}: {result[0][:20]}...")
        else:
            print(f"[DEBUG] No baseline found for {filename}")
        return result[0] if result else None
    
    def close(self):
        """Close database connection"""
        self.conn.close()