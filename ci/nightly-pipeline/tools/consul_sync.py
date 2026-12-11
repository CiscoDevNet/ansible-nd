#!/usr/bin/env python3
"""
Consul KV Sync Tool for ND Nightly Pipeline

Syncs pipeline files (Jenkinsfiles + YAML playbooks) to Consul KV store.
Excludes documentation, markdown, and learning files.

Usage:
    python3 consul_sync.py [--consul-host HOST] [--consul-port PORT] [--prefix PREFIX]
    python3 consul_sync.py --dry-run
    python3 consul_sync.py --verify

Examples:
    python3 consul_sync.py --consul-host consul.example.com
    python3 consul_sync.py --dry-run --prefix releases/my-pipeline
    python3 consul_sync.py --verify  # Verify synced files in Consul
"""

import os
import sys
import argparse
import subprocess
from pathlib import Path
from typing import List, Tuple, Optional
from dataclasses import dataclass
from enum import Enum


class SyncMethod(Enum):
    """Available sync methods"""
    CONSUL = "consul"
    CURL = "curl"
    REQUESTS = "requests"


class Color:
    """ANSI color codes"""
    RESET = '\033[0m'
    RED = '\033[0;31m'
    GREEN = '\033[0;32m'
    YELLOW = '\033[1;33m'
    BLUE = '\033[0;34m'


@dataclass
class SyncConfig:
    """Sync configuration"""
    consul_host: str = "localhost"
    consul_port: int = 8500
    consul_prefix: str = "releases/ansible-nd-pipeline-20261120"
    pipeline_dir: str = "nd_pipeline"
    dry_run: bool = False
    verify_only: bool = False
    method: Optional[SyncMethod] = None


class Logger:
    """Simple logger with colors"""

    @staticmethod
    def info(msg: str) -> None:
        print(f"{Color.BLUE}[INFO]{Color.RESET} {msg}")

    @staticmethod
    def success(msg: str) -> None:
        print(f"{Color.GREEN}[✓]{Color.RESET} {msg}")

    @staticmethod
    def error(msg: str) -> None:
        print(f"{Color.RED}[ERROR]{Color.RESET} {msg}")

    @staticmethod
    def warning(msg: str) -> None:
        print(f"{Color.YELLOW}[WARN]{Color.RESET} {msg}")

    @staticmethod
    def header(msg: str) -> None:
        print()
        print("╔" + "═" * 66 + "╗")
        print("║ " + msg.center(64) + " ║")
        print("╚" + "═" * 66 + "╝")
        print()


class FileFinder:
    """Find files to sync"""

    EXCLUDE_EXTENSIONS = {'.md', '.txt'}
    EXCLUDE_PATHS = {'.git', 'docs', 'docs_backup', 'learning', 'knowledge'}

    @staticmethod
    def should_include(filepath: Path) -> bool:
        """Check if file should be included"""
        # Check suffix
        if filepath.suffix in FileFinder.EXCLUDE_EXTENSIONS:
            return False

        # Check path components
        for part in filepath.parts:
            if any(exclude in part for exclude in FileFinder.EXCLUDE_PATHS):
                return False

        # Include Jenkinsfiles and YAML files
        return filepath.name.startswith('Jenkinsfile') or filepath.suffix in {'.yaml', '.yml'}

    @staticmethod
    def find_files(pipeline_dir: str) -> List[Path]:
        """Find all files to sync"""
        pipeline_path = Path(pipeline_dir)
        if not pipeline_path.exists():
            raise FileNotFoundError(f"Pipeline directory not found: {pipeline_dir}")

        files = []
        for filepath in pipeline_path.rglob('*'):
            if filepath.is_file() and FileFinder.should_include(filepath):
                files.append(filepath)

        return sorted(files)


class ConsulClient:
    """Consul client for KV operations"""

    def __init__(self, host: str, port: int, prefix: str, method: SyncMethod):
        self.host = host
        self.port = port
        self.prefix = prefix
        self.method = method
        self.base_url = f"http://{host}:{port}/v1/kv"

    def _sync_consul_cli(self, key: str, filepath: Path) -> Tuple[bool, str]:
        """Sync using consul CLI"""
        try:
            subprocess.run(
                ['consul', 'kv', 'put', key, f'@{filepath}'],
                capture_output=True,
                check=True,
                timeout=30
            )
            return True, ""
        except subprocess.CalledProcessError as e:
            return False, e.stderr.decode() if e.stderr else str(e)
        except FileNotFoundError:
            return False, "consul CLI not found"
        except subprocess.TimeoutExpired:
            return False, "timeout"

    def _sync_curl(self, key: str, filepath: Path) -> Tuple[bool, str]:
        """Sync using curl"""
        try:
            with open(filepath, 'rb') as f:
                data = f.read()

            result = subprocess.run(
                ['curl', '-s', '-X', 'PUT', '--data-binary', '@-',
                 f'{self.base_url}/{key}'],
                input=data,
                capture_output=True,
                timeout=30
            )

            if result.returncode == 0 and result.stdout.strip() == b'true':
                return True, ""
            else:
                return False, result.stdout.decode() if result.stdout else "Unknown error"
        except subprocess.CalledProcessError as e:
            return False, str(e)
        except FileNotFoundError:
            return False, "curl not found"
        except subprocess.TimeoutExpired:
            return False, "timeout"

    def _sync_requests(self, key: str, filepath: Path) -> Tuple[bool, str]:
        """Sync using requests library"""
        try:
            import requests
        except ImportError:
            return False, "requests library not installed"

        try:
            with open(filepath, 'rb') as f:
                data = f.read()

            url = f"{self.base_url}/{key}"
            response = requests.put(url, data=data, timeout=30)

            if response.status_code in {200, 201}:
                return True, ""
            else:
                return False, f"HTTP {response.status_code}: {response.text}"
        except Exception as e:
            return False, str(e)

    def sync(self, key: str, filepath: Path) -> Tuple[bool, str]:
        """Sync a single file"""
        if self.method == SyncMethod.CONSUL:
            return self._sync_consul_cli(key, filepath)
        elif self.method == SyncMethod.CURL:
            return self._sync_curl(key, filepath)
        elif self.method == SyncMethod.REQUESTS:
            return self._sync_requests(key, filepath)
        else:
            return False, f"Unknown method: {self.method}"

    def verify(self, key: str) -> Tuple[bool, str]:
        """Verify a key exists in Consul"""
        try:
            result = subprocess.run(
                ['consul', 'kv', 'get', key],
                capture_output=True,
                timeout=10
            )
            if result.returncode == 0:
                return True, f"Found in Consul ({len(result.stdout)} bytes)"
            else:
                return False, "Not found in Consul"
        except FileNotFoundError:
            # Fallback to curl
            try:
                result = subprocess.run(
                    ['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}',
                     f'{self.base_url}/{key}'],
                    capture_output=True,
                    timeout=10
                )
                http_code = result.stdout.decode().strip()
                if http_code == '200':
                    return True, f"Found in Consul (HTTP 200)"
                else:
                    return False, f"Not found (HTTP {http_code})"
            except Exception as e:
                return False, str(e)
        except Exception as e:
            return False, str(e)


def detect_sync_method() -> SyncMethod:
    """Detect available sync method"""
    for method in [SyncMethod.CONSUL, SyncMethod.CURL, SyncMethod.REQUESTS]:
        try:
            if method == SyncMethod.REQUESTS:
                import requests
                return method
            else:
                subprocess.run(
                    [method.value, '--version'],
                    capture_output=True,
                    timeout=5
                )
                return method
        except (FileNotFoundError, ImportError, subprocess.TimeoutExpired):
            continue

    return None


def main():
    parser = argparse.ArgumentParser(
        description='Consul KV Sync Tool for ND Nightly Pipeline',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s --consul-host consul.example.com
  %(prog)s --dry-run
  %(prog)s --verify
  %(prog)s --method requests
        '''
    )

    parser.add_argument('--consul-host', default='localhost',
                        help='Consul server hostname (default: localhost)')
    parser.add_argument('--consul-port', type=int, default=8500,
                        help='Consul server port (default: 8500)')
    parser.add_argument('--prefix', default='releases/ansible-nd-pipeline-20261120',
                        help='Consul KV prefix')
    parser.add_argument('--dry-run', action='store_true',
                        help='Show what would be synced without actual sync')
    parser.add_argument('--verify', action='store_true',
                        help='Verify synced files in Consul (requires synced files)')
    parser.add_argument('--method', choices=['consul', 'curl', 'requests'],
                        help='Sync method (auto-detected if not specified)')

    args = parser.parse_args()

    # Create config
    config = SyncConfig(
        consul_host=args.consul_host,
        consul_port=args.consul_port,
        consul_prefix=args.prefix,
        dry_run=args.dry_run,
        verify_only=args.verify,
        method=SyncMethod(args.method) if args.method else None
    )

    # Header
    Logger.header("Consul KV Sync Tool - ND Nightly Pipeline")

    # Detect method if not specified
    if config.method is None:
        config.method = detect_sync_method()
        if config.method is None:
            Logger.error("No suitable sync method found")
            Logger.error("Install consul CLI or curl, or use: pip install requests")
            sys.exit(1)

    Logger.info(f"Using sync method: {config.method.value}")

    # Find files
    Logger.info("Scanning for files to sync...")
    try:
        files = FileFinder.find_files(config.pipeline_dir)
    except FileNotFoundError as e:
        Logger.error(str(e))
        sys.exit(1)

    if not files:
        Logger.error("No files found to sync")
        sys.exit(1)

    Logger.info(f"Found {len(files)} files to sync")
    print()

    # Count file types
    jenkinsfile_count = sum(1 for f in files if f.name.startswith('Jenkinsfile'))
    yaml_count = sum(1 for f in files if f.suffix in {'.yaml', '.yml'})

    Logger.info("File breakdown:")
    print(f"  Jenkinsfiles: {jenkinsfile_count}")
    print(f"  YAML files:   {yaml_count}")
    print()

    Logger.info("Configuration:")
    print(f"  Consul Host: {config.consul_host}")
    print(f"  Consul Port: {config.consul_port}")
    print(f"  Consul Prefix: {config.consul_prefix}")
    print(f"  Sync Method: {config.method.value}")
    print(f"  Dry Run: {config.dry_run}")
    print()

    # Verify mode
    if config.verify_only:
        Logger.info("Verifying synced files in Consul...")
        client = ConsulClient(
            config.consul_host,
            config.consul_port,
            config.consul_prefix,
            config.method
        )

        verified = 0
        missing = 0

        for filepath in files:
            rel_path = str(filepath.relative_to(config.pipeline_dir))
            key = f"{config.consul_prefix}/{rel_path}"
            success, msg = client.verify(key)

            if success:
                Logger.success(f"{rel_path}")
                verified += 1
            else:
                Logger.error(f"{rel_path} - {msg}")
                missing += 1

        print()
        Logger.header("Verification Complete")
        Logger.info("Results:")
        Logger.success(f"Verified: {verified}")
        if missing > 0:
            Logger.error(f"Missing: {missing}")
        print()

        sys.exit(0 if missing == 0 else 1)

    # Sync mode
    if not config.dry_run:
        response = input("Proceed with syncing? (yes/no) ")
        if response.lower() not in {'yes', 'y'}:
            Logger.warning("Sync cancelled")
            sys.exit(0)
        print()

    Logger.info("Starting sync...")
    print()

    client = ConsulClient(
        config.consul_host,
        config.consul_port,
        config.consul_prefix,
        config.method
    )

    synced = 0
    failed = 0

    for filepath in files:
        rel_path = str(filepath.relative_to(config.pipeline_dir))
        key = f"{config.consul_prefix}/{rel_path}"

        if config.dry_run:
            print(f"  [DRY-RUN] Would sync: {rel_path}")
            synced += 1
        else:
            success, error = client.sync(key, filepath)
            if success:
                Logger.success(rel_path)
                synced += 1
            else:
                Logger.error(f"{rel_path} - {error}")
                failed += 1

    # Summary
    print()
    Logger.header("Sync Complete")
    Logger.info("Results:")
    print(f"  Total Files: {len(files)}")
    Logger.success(f"Synced: {synced}")
    if failed > 0:
        Logger.error(f"Failed: {failed}")
    print()

    if config.dry_run:
        Logger.warning("This was a dry-run. No files were actually synced.")
        print()

    sys.exit(0 if failed == 0 else 1)


if __name__ == '__main__':
    main()
