"""
Auditor Server - Receives scan reports and provides GUI dashboard
"""
import socket
import threading
import json
import time
import csv
from datetime import datetime, timedelta
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
import tkinter as tk
from tkinter import scrolledtext, ttk, messagebox, filedialog
from security_config import PORT, AES_KEY
from auth_manager import AuthManager
from database_manager import DatabaseManager

class AuditorServer:
    """Auditor server with professional GUI dashboard"""
    
    def __init__(self):
        self.port = PORT
        self.aes_key = AES_KEY
        self.auth_manager = AuthManager()
        self.nonce_cache = {}
        self.running = False
        self.server_thread = None
        self.init_gui()
        self.start_server()
    
    def init_gui(self):
        """Initialize Tkinter GUI with clean, professional design"""
        self.root = tk.Tk()
        self.root.title("FIM Security Auditor v1.0")
        self.root.geometry("1000x700")
        self.root.configure(bg='#f0f0f0')
        main_frame = tk.Frame(self.root, bg='#f0f0f0', padx=20, pady=20)
        main_frame.pack(fill=tk.BOTH, expand=True)
        header_frame = tk.Frame(main_frame, bg='#2c3e50', height=80)
        header_frame.pack(fill=tk.X, pady=(0, 20))
        header_frame.pack_propagate(False)
        title_label = tk.Label(
            header_frame,
            text="🔒 FILE INTEGRITY MONITOR",
            font=("Arial", 20, "bold"),
            fg='white',
            bg='#2c3e50'
        )
        title_label.pack(side=tk.LEFT, padx=20)
        status_frame = tk.Frame(header_frame, bg='#2c3e50')
        status_frame.pack(side=tk.RIGHT, padx=20)
        
        tk.Label(
            status_frame,
            text="Server Status:",
            font=("Arial", 10),
            fg='white',
            bg='#2c3e50'
        ).pack(side=tk.LEFT, padx=(0, 10))
        
        self.status_indicator = tk.Label(
            status_frame,
            text="●",
            font=("Arial", 20),
            fg='#2ecc71',  # Green
            bg='#2c3e50'
        )
        self.status_indicator.pack(side=tk.LEFT)
        content_frame = tk.Frame(main_frame, bg='#f0f0f0')
        content_frame.pack(fill=tk.BOTH, expand=True)
        left_panel = tk.Frame(content_frame, bg='white', relief=tk.RAISED, borderwidth=1)
        left_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))
        health_card = tk.Frame(left_panel, bg='white', padx=20, pady=20)
        health_card.pack(fill=tk.X, pady=(0, 20))
        tk.Label(
            health_card,
            text="SYSTEM HEALTH",
            font=("Arial", 12, "bold"),
            bg='white',
            fg='#34495e'
        ).pack(anchor=tk.W)
        db_frame = tk.Frame(health_card, bg='white')
        db_frame.pack(fill=tk.X, pady=10)
        
        tk.Label(
            db_frame,
            text="Database Integrity:",
            font=("Arial", 10),
            bg='white'
        ).pack(side=tk.LEFT)
        
        self.db_status = tk.Label(
            db_frame,
            text="●",
            font=("Arial", 16),
            fg='#2ecc71',
            bg='white'
        )
        self.db_status.pack(side=tk.RIGHT)
        conn_frame = tk.Frame(health_card, bg='white')
        conn_frame.pack(fill=tk.X, pady=5)
        
        tk.Label(
            conn_frame,
            text="Active Connections:",
            font=("Arial", 10),
            bg='white'
        ).pack(side=tk.LEFT)
        
        self.conn_count = tk.Label(
            conn_frame,
            text="0",
            font=("Arial", 10, "bold"),
            bg='white'
        )
        self.conn_count.pack(side=tk.RIGHT)
        activity_card = tk.Frame(left_panel, bg='white', padx=20, pady=20)
        activity_card.pack(fill=tk.BOTH, expand=True)
        
        tk.Label(
            activity_card,
            text="RECENT ACTIVITY",
            font=("Arial", 12, "bold"),
            bg='white',
            fg='#34495e'
        ).pack(anchor=tk.W, pady=(0, 10))
        activity_container = tk.Frame(activity_card, bg='white')
        activity_container.pack(fill=tk.BOTH, expand=True)
        
        self.activity_listbox = tk.Listbox(
            activity_container,
            height=15,
            bg='white',
            fg='#2c3e50',
            font=("Consolas", 9),
            borderwidth=0,
            highlightthickness=0
        )
        
        scrollbar = tk.Scrollbar(activity_container)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.activity_listbox.config(yscrollcommand=scrollbar.set)
        scrollbar.config(command=self.activity_listbox.yview)
        
        self.activity_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        right_panel = tk.Frame(content_frame, bg='white', relief=tk.RAISED, borderwidth=1)
        right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        alerts_card = tk.Frame(right_panel, bg='white', padx=20, pady=20)
        alerts_card.pack(fill=tk.BOTH, expand=True)
        
        tk.Label(
            alerts_card,
            text="SECURITY ALERTS",
            font=("Arial", 12, "bold"),
            bg='white',
            fg='#34495e'
        ).pack(anchor=tk.W, pady=(0, 10))
        alert_count_frame = tk.Frame(alerts_card, bg='white')
        alert_count_frame.pack(fill=tk.X, pady=(0, 10))
        tk.Label(
            alert_count_frame,
            text="Total Alerts:",
            font=("Arial", 10),
            bg='white'
        ).pack(side=tk.LEFT)
        
        self.alert_count = tk.Label(
            alert_count_frame,
            text="0",
            font=("Arial", 10, "bold"),
            bg='white'
        )
        self.alert_count.pack(side=tk.RIGHT)
        self.alert_text = scrolledtext.ScrolledText(
            alerts_card,
            height=20,
            bg='#f8f9fa',
            fg='#2c3e50',
            font=("Consolas", 9),
            wrap=tk.WORD,
            borderwidth=1,
            relief=tk.SUNKEN
        )
        self.alert_text.pack(fill=tk.BOTH, expand=True)
        self.alert_text.tag_config("INFO", foreground="#3498db")      # Blue
        self.alert_text.tag_config("WARNING", foreground="#f39c12")   # Orange
        self.alert_text.tag_config("ERROR", foreground="#e74c3c")     # Red
        self.alert_text.tag_config("SUCCESS", foreground="#27ae60")   # Green
        control_panel = tk.Frame(main_frame, bg='#ecf0f1', height=60)
        control_panel.pack(fill=tk.X, pady=(20, 0))
        control_panel.pack_propagate(False)
        button_frame = tk.Frame(control_panel, bg='#ecf0f1')
        button_frame.pack(pady=10)
        self.verify_btn = tk.Button(
            button_frame,
            text="🔍 Verify Database",
            command=self.verify_database,
            bg='#3498db',
            fg='white',
            font=("Arial", 10, "bold"),
            padx=15,
            pady=5,
            borderwidth=0
        )
        self.verify_btn.pack(side=tk.LEFT, padx=5)
        self.export_btn = tk.Button(
            button_frame,
            text="📊 Export Report",
            command=self.export_report,
            bg='#2ecc71',
            fg='white',
            font=("Arial", 10, "bold"),
            padx=15,
            pady=5,
            borderwidth=0
        )
        self.export_btn.pack(side=tk.LEFT, padx=5)
        
        self.clear_btn = tk.Button(
            button_frame,
            text="🗑️ Clear Alerts",
            command=self.clear_alerts,
            bg='#95a5a6',
            fg='white',
            font=("Arial", 10, "bold"),
            padx=15,
            pady=5,
            borderwidth=0
        )
        self.clear_btn.pack(side=tk.LEFT, padx=5)
        
        # Refresh Button
        self.refresh_btn = tk.Button(
            button_frame,
            text="🔄 Refresh",
            command=self.refresh_dashboard,
            bg='#9b59b6',
            fg='white',
            font=("Arial", 10, "bold"),
            padx=15,
            pady=5,
            borderwidth=0
        )
        self.refresh_btn.pack(side=tk.LEFT, padx=5)
        
        # ===== STATUS BAR =====
        self.status_bar = tk.Label(
            self.root,
            text="Ready | Server: Starting...",
            bd=1,
            relief=tk.SUNKEN,
            anchor=tk.W,
            bg='#34495e',
            fg='white',
            font=("Arial", 9)
        )
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # Initialize counters
        self.alert_counter = 0
        self.connection_counter = 0
        
        # Start update thread
        self.update_thread = threading.Thread(target=self.update_dashboard, daemon=True)
        self.update_thread.start()
    
    def log_alert(self, message: str, level: str = "INFO"):
        """
        Log alert to GUI with color coding
        
        Args:
            message: Alert message
            level: Alert level (INFO, WARNING, ERROR, SUCCESS)
        """
        timestamp = datetime.now().strftime("%H:%M:%S")
        log_entry = f"[{timestamp}] {message}\n"
        
        # Insert at beginning (newest first)
        self.alert_text.insert("1.0", log_entry)
        
        # Apply color tag to the line
        self.alert_text.tag_add(level, "1.0", "2.0")
        
        # Update alert counter
        self.alert_counter += 1
        self.alert_count.config(text=str(self.alert_counter))
        
        # Auto-scroll is not needed since we insert at top
    
    def clear_alerts(self):
        """Clear alert text area"""
        self.alert_text.delete("1.0", tk.END)
        self.alert_counter = 0
        self.alert_count.config(text="0")
        self.log_alert("Alerts cleared", "INFO")
    
    def refresh_dashboard(self):
        """Refresh dashboard data"""
        self.log_alert("Dashboard refreshed", "INFO")
        self.update_status_bar("Dashboard refreshed")
    
    def verify_database(self):
        """Verify database integrity and update GUI"""
        self.verify_btn.config(state=tk.DISABLED, text="🔍 Verifying...")
        
        def verify():
            try:
                db_manager = DatabaseManager()
                if db_manager.verify_database_integrity():
                    self.log_alert("Database integrity verified - No tampering detected", "SUCCESS")
                    self.db_status.config(fg='#2ecc71')  # Green
                    messagebox.showinfo("Integrity Check", "✓ Database integrity verified successfully!")
                else:
                    self.log_alert("WARNING: Database integrity compromised!", "ERROR")
                    self.db_status.config(fg='#e74c3c')  # Red
                    messagebox.showerror("Integrity Check", "✗ Database integrity compromised!")
                
                db_manager.close()
            except Exception as e:
                self.log_alert(f"Integrity check error: {e}", "ERROR")
            
            self.verify_btn.config(state=tk.NORMAL, text="🔍 Verify Database")
        
        # Run in separate thread
        threading.Thread(target=verify, daemon=True).start()
    
    def export_report(self):
        """Export security report to CSV file"""
        try:
            # Ask for save location
            filename = filedialog.asksaveasfilename(
                defaultextension=".csv",
                filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
                initialfile=f"fim_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            )
            
            if not filename:
                return
            
            # Create database connection
            db_manager = DatabaseManager()
            
            # Get all audit logs
            db_manager.cursor.execute("""
                SELECT timestamp, username, filename, file_hash, status 
                FROM audit_logs 
                ORDER BY timestamp DESC
            """)
            
            rows = db_manager.cursor.fetchall()
            
            # Write to CSV
            with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
                writer = csv.writer(csvfile)
                
                # Write header
                writer.writerow(['Timestamp', 'Username', 'Filename', 'File Hash', 'Status', 'Description'])
                
                # Write data
                for row in rows:
                    timestamp, username, filename, file_hash, status = row
                    
                    # Add description based on status
                    if status == 'changed':
                        description = 'File content modified'
                    elif status == 'added':
                        description = 'New file detected'
                    elif status == 'removed':
                        description = 'File deleted'
                    else:
                        description = 'File unchanged'
                    
                    writer.writerow([timestamp, username, filename, file_hash[:32] + '...', status, description])
            
            db_manager.close()
            
            self.log_alert(f"Report exported to: {filename}", "SUCCESS")
            messagebox.showinfo("Export Successful", f"Report exported to:\n{filename}")
            
        except Exception as e:
            self.log_alert(f"Export failed: {e}", "ERROR")
            messagebox.showerror("Export Error", f"Failed to export report:\n{e}")
    
    def update_status_bar(self, message: str):
        """Update status bar message"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        status = "Running" if self.running else "Stopped"
        self.status_bar.config(text=f"{timestamp} | Server: {status} | {message}")
    
    def update_dashboard(self):
        """Update dashboard periodically"""
        while True:
            try:
                # Update activity list
                self.update_activity_list()
                
                # Update connection count (simplified)
                self.conn_count.config(text=str(len(self.nonce_cache)))
                
                time.sleep(5)
                
            except Exception as e:
                print(f"Dashboard update error: {e}")
                time.sleep(10)
    
    def update_activity_list(self):
        """Update recent activity list"""
        try:
            db_manager = DatabaseManager()
            
            # Get recent activity
            db_manager.cursor.execute("""
                SELECT timestamp, username, filename, status 
                FROM audit_logs 
                ORDER BY timestamp DESC 
                LIMIT 10
            """)
            
            activities = db_manager.cursor.fetchall()
            db_manager.close()
            
            # Clear and update listbox
            self.activity_listbox.delete(0, tk.END)
            
            for activity in activities:
                timestamp, username, filename, status = activity
                
                # Format timestamp
                try:
                    dt = datetime.fromisoformat(timestamp)
                    time_str = dt.strftime("%H:%M")
                except:
                    time_str = timestamp[11:16]
                
                # Truncate filename if too long
                if len(filename) > 30:
                    display_name = filename[:27] + "..."
                else:
                    display_name = filename
                
                # Color coding for status
                if status == 'changed':
                    status_color = "⚠️"
                elif status == 'added':
                    status_color = "➕"
                elif status == 'removed':
                    status_color = "➖"
                else:
                    status_color = "✓"
                
                entry = f"{time_str} {status_color} {username}: {display_name}"
                self.activity_listbox.insert(tk.END, entry)
                
        except Exception as e:
            print(f"Activity update error: {e}")
    
    # ===== SERVER FUNCTIONS (same as before) =====
    
    def decrypt_data(self, encrypted_data: dict) -> str:
        """Decrypt data using AES-256-CBC"""
        try:
            ciphertext = bytes.fromhex(encrypted_data['ciphertext'])
            iv = bytes.fromhex(encrypted_data['iv'])
            
            cipher = Cipher(algorithms.AES(self.aes_key), modes.CBC(iv))
            decryptor = cipher.decryptor()
            
            padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            
            # Remove padding
            unpadder = padding.PKCS7(128).unpadder()
            plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
            
            return plaintext.decode('utf-8')
        except Exception as e:
            self.log_alert(f"Decryption failed: {e}", "ERROR")
            return None
    
    def check_replay_attack(self, packet: dict, username: str) -> bool:
        """Check for replay attacks"""
        nonce = packet.get('nonce')
        timestamp = packet.get('timestamp')
        
        if not nonce or not timestamp:
            return True
        
        # Check timestamp (reject if > 5 minutes old)
        try:
            packet_time = datetime.fromisoformat(timestamp)
            if datetime.now() - packet_time > timedelta(minutes=5):
                self.log_alert(f"Stale timestamp from {username}", "WARNING")
                return True
        except:
            return True
        
        # Check nonce uniqueness
        if username not in self.nonce_cache:
            self.nonce_cache[username] = set()
        
        if nonce in self.nonce_cache[username]:
            self.log_alert(f"Duplicate nonce detected from {username}", "ERROR")
            return True
        
        # Add nonce to cache
        self.nonce_cache[username].add(nonce)
        
        # Clean old nonces (keep last 1000)
        if len(self.nonce_cache[username]) > 1000:
            nonces = list(self.nonce_cache[username])
            self.nonce_cache[username] = set(nonces[-1000:])
        
        return False
    
    def handle_client(self, client_socket: socket.socket, address: tuple):
        """Handle client connection"""
        try:
            # Receive data
            data = client_socket.recv(65535)
            if not data:
                return
            
            encrypted_packet = json.loads(data.decode())
            
            # Decrypt
            decrypted = self.decrypt_data(encrypted_packet)
            if not decrypted:
                client_socket.send(json.dumps({'status': 'error', 'message': 'Decryption failed'}).encode())
                return
            
            packet = json.loads(decrypted)
            message_type = packet.get('type')
            
            if message_type == 'auth':
                response = self.handle_auth(packet, address)
            elif message_type == 'scan':
                response = self.handle_scan(packet, address)
            else:
                response = {'status': 'error', 'message': 'Unknown message type'}
            
            # Send response
            client_socket.send(json.dumps(response).encode())
            
        except json.JSONDecodeError:
            self.log_alert(f"Invalid JSON from {address[0]}", "ERROR")
        except Exception as e:
            self.log_alert(f"Client handling error: {e}", "ERROR")
        finally:
            client_socket.close()
    
    def handle_auth(self, packet: dict, address: tuple) -> dict:
        """Handle authentication request"""
        data = packet.get('data', {})
        username = data.get('username')
        password = data.get('password')
        
        self.log_alert(f"Auth attempt: {username} from {address[0]}", "INFO")
        
        if not username or not password:
            return {'status': 'error', 'message': 'Missing credentials'}
        
        if self.check_replay_attack(packet, username):
            return {'status': 'error', 'message': 'Replay attack detected'}
        
        # Create a new DatabaseManager instance
        db_manager = DatabaseManager()
        if db_manager.verify_user(username, password, self.auth_manager):
            self.log_alert(f"User {username} authenticated", "SUCCESS")
            db_manager.close()
            return {'status': 'success', 'message': 'Authentication successful'}
        else:
            self.log_alert(f"Failed auth for {username}", "WARNING")
            db_manager.close()
            time.sleep(1)
            return {'status': 'error', 'message': 'Invalid credentials'}
    
    def handle_scan(self, packet: dict, address: tuple) -> dict:
        """Handle scan data"""
        data = packet.get('data', {})
        username = data.get('username')
        directory = data.get('directory')
        file_hashes = data.get('file_hashes', {})
        
        if not username:
            return {'status': 'error', 'message': 'Missing username'}
        
        if self.check_replay_attack(packet, username):
            return {'status': 'error', 'message': 'Replay attack detected'}
        
        self.log_alert(f"Scan from {username}: {len(file_hashes)} files", "INFO")       
        # Create a new DatabaseManager instance
        db_manager = DatabaseManager()        
        changes_detected = 0
        for filename, file_hash in file_hashes.items():
            baseline = db_manager.get_baseline_hash(filename, username)
            
            if not baseline:
                status = "added"
                changes_detected += 1
                self.log_alert(f"New file: {filename}", "INFO")
            elif baseline != file_hash:
                status = "changed"
                changes_detected += 1
                self.log_alert(f"File changed: {filename}", "WARNING")
            else:
                status = "unchanged"                      
            db_manager.log_file_event(username, filename, file_hash, status)        
        db_manager.close()        
        message = f"Scan processed. Changes: {changes_detected}"
        self.update_status_bar(f"Last scan: {datetime.now().strftime('%H:%M:%S')}")
        
        return {
            'status': 'success', 
            'message': message,
            'changes_detected': changes_detected
        }
    
    def server_loop(self):
        """Main server loop"""
        try:
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_socket.bind(('0.0.0.0', self.port))
            server_socket.listen(5)
            
            self.running = True
            self.status_indicator.config(fg='#2ecc71')  # Green
            self.log_alert(f"Server started on port {self.port}", "SUCCESS")
            self.update_status_bar("Server running")
            
            while self.running:
                try:
                    client_socket, address = server_socket.accept()
                    self.connection_counter += 1
                    self.log_alert(f"Connection #{self.connection_counter} from {address[0]}", "INFO")                    
                    client_thread = threading.Thread(
                        target=self.handle_client,
                        args=(client_socket, address),
                        daemon=True
                    )
                    client_thread.start()
                    
                except Exception as e:
                    if self.running:
                        self.log_alert(f"Connection error: {e}", "ERROR")
        
        except Exception as e:
            self.log_alert(f"Server error: {e}", "ERROR")
            self.status_indicator.config(fg='#e74c3c')  # Red
        finally:
            if 'server_socket' in locals():
                server_socket.close()
    
    def start_server(self):
        """Start server in background thread"""
        self.server_thread = threading.Thread(target=self.server_loop, daemon=True)
        self.server_thread.start()
    
    def run(self):
        """Start GUI main loop"""
        self.root.mainloop()

def setup_initial_user():
    """Setup initial admin user for testing"""
    db = DatabaseManager()
    auth = AuthManager()
    
    # Check if users exist
    db.cursor.execute("SELECT COUNT(*) FROM users")
    count = db.cursor.fetchone()[0]
    print(f"Found {count} existing users")
    
    if count == 0:
        print("\n=== First Time Setup ===")
        print("No users found. Creating admin user...")
        username = input("Enter admin username: ").strip()
        password = input("Enter admin password: ").strip()
        
        if db.add_user(username, password, auth):
            print(f"✓ User '{username}' created successfully")
        else:
            print("✗ Failed to create user")
    else:
        print("Existing users found in database")
        db.cursor.execute("SELECT username FROM users")
        users = db.cursor.fetchall()
        print("Existing users:", [user[0] for user in users])
    
    db.close()

if __name__ == "__main__":
    # Setup initial user
    setup_initial_user()
    
    # Start auditor server with GUI
    server = AuditorServer()
    server.run()