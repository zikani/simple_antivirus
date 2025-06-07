"""
Command-line interface for SecureShield Antivirus.
"""

import os
import sys
import argparse
import json
from datetime import datetime
from pathlib import Path

from .core.virus_database import VirusDatabase, create_sample_database


def main():
    """Main entry point for the CLI."""
    parser = argparse.ArgumentParser(description='SecureShield Antivirus CLI')
    subparsers = parser.add_subparsers(dest='command', help='Command to execute')
    
    # Create sample database command
    sample_parser = subparsers.add_parser('create-sample', help='Create a sample virus database')
    sample_parser.add_argument('--output', '-o', help='Output database file path')
    
    # Scan command
    scan_parser = subparsers.add_parser('scan', help='Scan files or directories')
    scan_parser.add_argument('path', help='File or directory to scan')
    scan_parser.add_argument('--database', '-d', help='Path to virus database file')
    scan_parser.add_argument('--recursive', '-r', action='store_true', help='Scan directories recursively')
    
    # Add signature command
    add_parser = subparsers.add_parser('add-signature', help='Add a new virus signature')
    add_parser.add_argument('--database', '-d', required=True, help='Path to virus database file')
    add_parser.add_argument('--name', '-n', required=True, help='Name of the malware')
    add_parser.add_argument('--signature', '-s', required=True, help='The signature (hash, pattern, etc.)')
    add_parser.add_argument('--type', '-t', required=True, choices=['md5', 'sha1', 'sha256', 'pattern'],
                           help='Type of signature')
    add_parser.add_argument('--threat-level', '-l', default='medium',
                           choices=['low', 'medium', 'high', 'critical'],
                           help='Threat level')
    add_parser.add_argument('--description', '-D', default='', help='Description of the malware')
    
    # Database info command
    info_parser = subparsers.add_parser('info', help='Show database information')
    info_parser.add_argument('--database', '-d', help='Path to virus database file')
    
    # Update database command
    update_parser = subparsers.add_parser('update', help='Update the virus database')
    update_parser.add_argument('--database', '-d', required=True, help='Path to virus database file')
    update_parser.add_argument('--file', '-f', required=True, help='JSON file with update data')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    try:
        if args.command == 'create-sample':
            db_path = args.output or os.path.join(os.getcwd(), 'virus_definitions.json')
            db = create_sample_database()
            db.db_path = db_path
            db.save_database()
            print(f"Sample database created at: {db_path}")
            
        elif args.command == 'scan':
            db = VirusDatabase(args.database) if args.database else VirusDatabase()
            scan_path = Path(args.path)
            
            if not scan_path.exists():
                print(f"Error: Path not found: {scan_path}")
                return
                
            if scan_path.is_file():
                print(f"Scanning file: {scan_path}")
                is_infected, detections = db.scan_file(str(scan_path))
                print_scan_results(scan_path, is_infected, detections)
            else:
                print(f"Scanning directory: {scan_path}")
                if args.recursive:
                    file_paths = scan_path.rglob('*')
                else:
                    file_paths = scan_path.glob('*')
                
                total_files = 0
                infected_files = 0
                
                for file_path in file_paths:
                    if file_path.is_file():
                        total_files += 1
                        is_infected, detections = db.scan_file(str(file_path))
                        if is_infected:
                            infected_files += 1
                            print_scan_results(file_path, is_infected, detections)
                
                print(f"\nScan complete. Scanned {total_files} files, found {infected_files} infected files.")
                
        elif args.command == 'add-signature':
            db = VirusDatabase(args.database)
            success = db.add_signature(
                name=args.name,
                signature=args.signature,
                signature_type=args.type,
                threat_level=args.threat_level,
                description=args.description
            )
            if success:
                print("Signature added successfully.")
                print(f"Database now contains {len(db.definitions['signatures'])} signatures.")
            else:
                print("Failed to add signature.")
                
        elif args.command == 'info':
            db = VirusDatabase(args.database) if args.database else VirusDatabase()
            info = db.get_database_info()
            
            print("\n=== Virus Database Information ===")
            print(f"Version: {info['version']}")
            print(f"Last Updated: {info['last_updated']}")
            print(f"Signature Count: {info['signature_count']}")
            print(f"Heuristic Rule Count: {info['heuristic_rule_count']}")
            print(f"Checksum Count: {info['checksum_count']}")
            
            if db.is_database_outdated():
                print("\nWARNING: The virus database is outdated!")
            else:
                print("\nVirus database is up to date.")
                
        elif args.command == 'update':
            try:
                with open(args.file, 'r') as f:
                    update_data = json.load(f)
                
                db = VirusDatabase(args.database)
                if db.update_database(update_data):
                    print("Database updated successfully.")
                    info = db.get_database_info()
                    print(f"New version: {info['version']}")
                    print(f"Last updated: {info['last_updated']}")
                else:
                    print("Failed to update database.")
            except FileNotFoundError:
                print(f"Error: Update file not found: {args.file}")
            except json.JSONDecodeError:
                print("Error: Invalid JSON format in update file.")
            except Exception as e:
                print(f"Error updating database: {e}")
    
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def print_scan_results(file_path, is_infected, detections):
    """Print the results of a file scan."""
    status = "INFECTED" if is_infected else "CLEAN"
    status_color = "\033[91m" if is_infected else "\033[92m"  # Red for infected, green for clean
    reset_color = "\033[0m"
    
    print(f"\n{status_color}[{status}]{reset_color} {file_path}")
    
    if is_infected:
        print("Detections:")
        for i, detection in enumerate(detections, 1):
            print(f"  {i}. {detection['name']} ({detection['type']}) - {detection['threat_level'].upper()}")
            if detection.get('description'):
                print(f"     {detection['description']}")


if __name__ == "__main__":
    main()
