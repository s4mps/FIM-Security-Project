"""
Authentication Manager - Handles password hashing and verification using bcrypt
"""
import bcrypt

class AuthManager:
    """Manages user authentication with bcrypt password hashing"""
    
    @staticmethod
    def hash_pwd(password: str) -> str:
        """
        Hash password using bcrypt with salt       
        Args:
            password: Plain text password           
        Returns:
            Hashed password string        """
        # Convert to bytes and hash with bcrypt
        salt = bcrypt.gensalt(rounds=12)
        hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
        return hashed.decode('utf-8')
    
    @staticmethod
    def check_pwd(password: str, hashed: str) -> bool:
        """
        Verify password against hash
        
        Args:
            password: Plain text password to verify
            hashed: Previously hashed password
            
        Returns:
            True if password matches, False otherwise
            
        Security: Uses constant-time comparison to prevent timing attacks
        """
        try:
            return bcrypt.checkpw(
                password.encode('utf-8'), 
                hashed.encode('utf-8')
            )
        except:
            return False