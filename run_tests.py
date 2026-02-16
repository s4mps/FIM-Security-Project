"""
Test runner script for FIM system
"""
import sys
import subprocess
import os

def run_tests():
    """Run all tests with pytest"""
    print("=" * 60)
    print("RUNNING FIM SYSTEM TESTS")
    print("=" * 60)
    
    # Run unit tests
    print("\n1. Running Unit Tests...")
    result = subprocess.run([
        sys.executable, "-m", "pytest",
        "tests/",
        "-v",  # Verbose output
        "--tb=short",  # Short traceback
        "--cov=.",  # Coverage report
        "--cov-report=term-missing"  # Show missing lines
    ])
    
    print("\n" + "=" * 60)
    print("TEST SUMMARY")
    print("=" * 60)
    
    if result.returncode == 0:
        print("✓ All tests passed!")
    else:
        print("✗ Some tests failed")
    
    return result.returncode

if __name__ == "__main__":
    # Add current directory to Python path
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    
    exit_code = run_tests()
    sys.exit(exit_code)