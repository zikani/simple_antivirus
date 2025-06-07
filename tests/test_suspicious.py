"""Test file with suspicious patterns for the antivirus to detect."""

import os

def suspicious_function():
    # This function contains patterns that should be detected as suspicious
    eval('print("This is a test eval call")')  # Suspicious: eval() call
    os.system("echo 'This is a test system call'")  # Suspicious: system() call
    
    # Suspicious: subprocess call
    import subprocess
    subprocess.call(["echo", "This is a test subprocess call"])
    
    # Suspicious: exec() call
    exec('print("This is a test exec call")')

if __name__ == "__main__":
    print("This is a test file with suspicious patterns.")
    suspicious_function()
