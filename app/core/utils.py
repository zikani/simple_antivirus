import os
import hashlib
import logging
from typing import Optional, Dict, Any, List
from pathlib import Path
import json
import platform
import psutil
import socket
import mimetypes
from typing import Union

logger = logging.getLogger(__name__)

def format_size(size_in_bytes: Union[int, float]) -> str:
    """
    Format a size in bytes to a human-readable string.
    
    Args:
        size_in_bytes: Size in bytes
        
    Returns:
        Formatted string with appropriate unit (B, KB, MB, GB, TB)
    """
    if size_in_bytes == 0:
        return "0 B"
    
    units = ['B', 'KB', 'MB', 'GB', 'TB']
    unit_index = 0
    size = float(size_in_bytes)
    
    while size >= 1024 and unit_index < len(units) - 1:
        size /= 1024
        unit_index += 1
    
    # Format to 2 decimal places, but remove trailing .0 if present
    if unit_index == 0:  # Bytes, don't show decimal
        return f"{int(size)} {units[unit_index]}"
    else:
        return f"{size:.2f}".rstrip('0').rstrip('.') + f" {units[unit_index]}"

def get_file_type(file_path: str) -> str:
    """
    Determine the file type based on its extension.
    
    Args:
        file_path: Path to the file
        
    Returns:
        String representing the file type (e.g., 'executable', 'document', 'archive', etc.)
    """
    if not os.path.isfile(file_path):
        return 'unknown'
    
    # Get file extension
    _, ext = os.path.splitext(file_path)
    ext = ext.lower()
    
    # Common executable extensions
    executable_extensions = {
        '.exe', '.dll', '.sys', '.drv', '.ocx', '.cpl', '.scr', '.msi', '.bat',
        '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.ps1', '.psm1'
    }
    
    # Document extensions
    document_extensions = {
        '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.pdf', '.txt',
        '.rtf', '.odt', '.ods', '.odp', '.csv'
    }
    
    # Archive extensions
    archive_extensions = {
        '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.xz', '.iso', '.cab',
        '.arj', '.lzh', '.lha', '.rpm', '.deb', '.pkg'
    }
    
    # Image extensions
    image_extensions = {
        '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff', '.tif', '.webp', '.svg'
    }
    
    # Script extensions
    script_extensions = {
        '.py', '.pyw', '.pyc', '.pyo', '.pyx', '.pyd', '.php', '.pl', '.pm',
        '.rb', '.sh', '.bash', '.csh', '.ksh', '.zsh', '.fish', '.ps1', '.psm1'
    }
    
    if ext in executable_extensions:
        return 'executable'
    elif ext in document_extensions:
        return 'document'
    elif ext in archive_extensions:
        return 'archive'
    elif ext in image_extensions:
        return 'image'
    elif ext in script_extensions:
        return 'script'
    else:
        # Try to guess the MIME type for other files
        mime_type, _ = mimetypes.guess_type(file_path)
        if mime_type:
            return mime_type.split('/')[0]  # Return main type (e.g., 'image' from 'image/jpeg')
        return 'unknown'

def get_system_info() -> Dict[str, Any]:
    """
    Get system information.
    
    Returns:
        Dictionary containing system information
    """
    try:
        system_info = {
            'platform': platform.system(),
            'platform_release': platform.release(),
            'platform_version': platform.version(),
            'architecture': platform.machine(),
            'hostname': socket.gethostname(),
            'processor': platform.processor(),
            'cpu_cores': psutil.cpu_count(logical=False),
            'total_ram': f"{psutil.virtual_memory().total / (1024**3):.2f} GB",
            'python_version': platform.python_version(),
            'current_user': os.getlogin(),
        }
        return system_info
    except Exception as e:
        logger.error(f"Error getting system info: {str(e)}")
        return {}

def calculate_file_hash(file_path: str, algorithm: str = 'sha256') -> Optional[str]:
    """
    Calculate the hash of a file.
    
    Args:
        file_path: Path to the file
        algorithm: Hash algorithm to use (default: sha256)
        
    Returns:
        Hex digest of the file hash or None if error occurs
    """
    if not os.path.isfile(file_path):
        logger.error(f"File not found: {file_path}")
        return None
        
    try:
        hash_func = getattr(hashlib, algorithm.lower(), None)
        if not hash_func:
            logger.error(f"Unsupported hash algorithm: {algorithm}")
            return None
            
        h = hash_func()
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                h.update(chunk)
        return h.hexdigest()
        
    except Exception as e:
        logger.error(f"Error calculating hash for {file_path}: {str(e)}")
        return None

def is_admin() -> bool:
    """
    Check if the current process is running with administrator/root privileges.
    
    Returns:
        bool: True if running as admin/root, False otherwise
    """
    try:
        if platform.system() == 'Windows':
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.geteuid() == 0
    except Exception as e:
        logger.error(f"Error checking admin privileges: {str(e)}")
        return False

def get_running_processes() -> List[Dict[str, Any]]:
    """
    Get a list of all running processes.
    
    Returns:
        List of dictionaries containing process information
    """
    processes = []
    try:
        for proc in psutil.process_iter(['pid', 'name', 'username', 'status', 'create_time']):
            try:
                process_info = proc.info
                process_info['create_time'] = process_info.get('create_time', 0)
                processes.append(process_info)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    except Exception as e:
        logger.error(f"Error getting running processes: {str(e)}")
    
    return processes

def scan_directory(directory: str, extensions: List[str] = None) -> List[str]:
    """
    Recursively scan a directory for files with specific extensions.
    
    Args:
        directory: Directory to scan
        extensions: List of file extensions to include (without leading .)
        
    Returns:
        List of file paths
    """
    file_paths = []
    
    try:
        for root, _, files in os.walk(directory):
            for file in files:
                if extensions:
                    if any(file.lower().endswith(f".{ext.lower()}") for ext in extensions):
                        file_paths.append(os.path.join(root, file))
                else:
                    file_paths.append(os.path.join(root, file))
    except Exception as e:
        logger.error(f"Error scanning directory {directory}: {str(e)}")
    
    return file_paths

def ensure_directory_exists(directory: str) -> bool:
    """
    Ensure a directory exists, creating it if necessary.
    
    Args:
        directory: Directory path
        
    Returns:
        bool: True if directory exists or was created, False otherwise
    """
    try:
        os.makedirs(directory, exist_ok=True)
        return True
    except Exception as e:
        logger.error(f"Error creating directory {directory}: {str(e)}")
        return False

def read_json_file(file_path: str) -> Optional[Dict[str, Any]]:
    """
    Read a JSON file and return its contents as a dictionary.
    
    Args:
        file_path: Path to the JSON file
        
    Returns:
        Dictionary with file contents or None if error occurs
    """
    try:
        with open(file_path, 'r') as f:
            return json.load(f)
    except Exception as e:
        logger.error(f"Error reading JSON file {file_path}: {str(e)}")
        return None

def write_json_file(file_path: str, data: Dict[str, Any]) -> bool:
    """
    Write a dictionary to a JSON file.
    
    Args:
        file_path: Path to the JSON file
        data: Dictionary to write
        
    Returns:
        bool: True if write was successful, False otherwise
    """
    try:
        with open(file_path, 'w') as f:
            json.dump(data, f, indent=2)
        return True
    except Exception as e:
        logger.error(f"Error writing JSON file {file_path}: {str(e)}")
        return False