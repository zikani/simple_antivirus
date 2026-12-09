"""Migration script to convert JSON signatures to SQLite database."""

import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from sentinel.core.signature_db import SignatureDatabase  # noqa: E402
from sentinel.utils.paths import signatures_path  # noqa: E402


def migrate():
    """Migrate signatures from JSON to SQLite."""
    json_path = signatures_path()
    
    if not json_path.exists():
        print(f"JSON signatures file not found: {json_path}")
        return False
    
    print(f"Migrating signatures from {json_path} to SQLite...")
    
    # Create SQLite database
    db = SignatureDatabase()
    
    # Import from JSON
    db.import_from_json(json_path)
    
    print("Migration completed successfully!")
    print(f"Database version: {db.version}")
    print(f"Hash blacklist entries: {len(db.hash_blacklist)}")
    print(f"Suspicious extensions: {len(db.suspicious_extensions)}")
    print(f"YARA rules: {len(db.yara_rules.rules) if db.yara_rules else 0}")
    
    db.close()
    
    return True


if __name__ == "__main__":
    success = migrate()
    sys.exit(0 if success else 1)
