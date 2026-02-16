"""
Security Configuration - Centralized security parameters
"""
import os

# Network configuration
SERVER_IP = "localhost"
PORT = 9999

# AES-256 key (32 bytes = 256 bits) - In production, use secure key management
# This is a demo key - generate new one for production
AES_KEY = b"0123456789abcdef0123456789abcdef"  # 32 bytes

# Global salt for additional security layers
GLOBAL_SALT = b"global_salt_for_extra_security"