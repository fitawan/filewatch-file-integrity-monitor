
"""
FileWatch - File Integrity Monitoring System

Description:
Monitors files using SHA-256 cryptographic hashing.
Detects modified, unchanged, new, and deleted files.
Stores baseline information and generates JSON reports.

Ethical Use:
This tool is intended for folders and files that you own
or have explicit permission to monitor.
Unauthorized monitoring is not permitted.
"""

import os
import json
import hashlib
import difflib
import argparse
from datetime import datetime
import time
import logging
import fnmatch

# --------------------------------------------------
# PROJECT CONFIGURATION
# --------------------------------------------------

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TEST_FOLDER = os.path.join(BASE_DIR, "test_folder")
BASELINE_FILE = os.path.join(BASE_DIR, "baseline.json")
REPORT_FOLDER = os.path.join(BASE_DIR, "reports")

LOG_FILE = os.path.join(BASE_DIR, "filewatch.log")

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)

# --------------------------------------------------
# CONFIGURATION MANAGEMENT
# --------------------------------------------------

def load_config():
    """Load ignore patterns from config.json."""

    config_path = os.path.join(
        os.path.dirname(BASELINE_FILE),
        "config.json"
    )

    try:
        with open(config_path, "r", encoding="utf-8") as file:
            config = json.load(file)

        return config.get("ignore_patterns", [])

    except (FileNotFoundError, json.JSONDecodeError) as error:
        print(f"Configuration error: {error}")
        return []
# --------------------------------------------------
# IGNORE PATTERN MANAGEMENT
# --------------------------------------------------

def should_ignore(relative_path, ignore_patterns):
    """Check whether a file or directory matches ignore patterns."""

    path_parts = relative_path.split(os.sep)

    for pattern in ignore_patterns:
        for part in path_parts:
            if fnmatch.fnmatch(part, pattern):
                return True

        if fnmatch.fnmatch(relative_path, pattern):
            return True

    return False
def log_file_change(change_type, file_path):
    """Log detected file changes and display a terminal alert."""

    message = f"{change_type}: {file_path}"

    logging.info(message)

    # ANSI colour codes for terminal alerts
    print(f"\033[93m[FILEWATCH ALERT] {message}\033[0m")

# --------------------------------------------------
# FILE HASHING
# --------------------------------------------------


def hash_file(file_path):
    """
    Calculate the SHA-256 hash of a file.

    Args:
        file_path (str): Path of the file.

    Returns:
        str: SHA-256 hash in hexadecimal format.
        None: If the file cannot be read.
    """

    sha256_hash = hashlib.sha256()

    try:
        with open(file_path, "rb") as file:
            for chunk in iter(lambda: file.read(4096), b""):
                sha256_hash.update(chunk)

        return sha256_hash.hexdigest()

    except (FileNotFoundError, PermissionError, OSError) as error:
        print(f"Error reading {file_path}: {error}")
        return None

def scan_directory(folder_path, ignore_patterns=None):
    """
    Scan a directory and collect file content and SHA-256 hashes.
    Ignore files and directories matching configured patterns.
    Continue scanning when individual files cannot be accessed.
    """

    file_data = {}

    if ignore_patterns is None:
        ignore_patterns = []

    def handle_walk_error(error):
        logging.error("Directory scanning error: %s", error)

    for root, directories, files in os.walk(
        folder_path, onerror=handle_walk_error
    ):
        directories.sort()
        files.sort()

        # Skip ignored directories
        relative_root = os.path.relpath(root, folder_path)

        directories[:] = [
            directory
            for directory in directories
            if not should_ignore(
                os.path.join(relative_root, directory),
                ignore_patterns
            )
        ]

        for filename in files:
            file_path = os.path.join(root, filename)

            relative_path = os.path.relpath(
                file_path, folder_path
            )

            # Skip files matching ignore patterns
            if should_ignore(relative_path, ignore_patterns):
                continue

            # Calculate SHA-256 hash
            file_hash = hash_file(file_path)

            if file_hash is None:
                logging.warning(
                    "Skipping unreadable file: %s", file_path
                )
                continue

            # Read file content
            try:
                with open(file_path, "rb") as file:
                    raw_content = file.read()

            except OSError as error:
                logging.warning(
                    "Skipping file %s: %s", file_path, error
                )
                continue

            # Decode text files; binary files get None
            try:
                content = raw_content.decode("utf-8")
            except UnicodeDecodeError:
                content = None

            file_data[relative_path] = {
                "content": content,
                "sha256": file_hash
            }

    return file_data

# --------------------------------------------------
# BASELINE MANAGEMENT
# --------------------------------------------------

def save_baseline(file_data):
    """
    Save initial file information as a baseline.

    Args:
        file_data (dict): File contents and SHA-256 hashes.

    Returns:
        bool: True if successfully saved, otherwise False.
    """

    baseline_data = {
        "created_at": datetime.now().astimezone().isoformat(),
        "files": file_data
    }

    temporary_file = BASELINE_FILE + ".tmp"

    try:
        with open(temporary_file, "w", encoding="utf-8") as file:
            json.dump(baseline_data, file, indent=4)

        os.replace(temporary_file, BASELINE_FILE)

        print("\nBaseline saved successfully.")
        return True

    except (PermissionError, OSError, TypeError) as error:
        print(f"Error saving baseline: {error}")

        if os.path.exists(temporary_file):
            os.remove(temporary_file)

        return False


def load_baseline():
    """
    Load and validate previously saved baseline information.

    Returns:
        dict: Valid baseline file records.
        None: If the baseline is invalid or unavailable.
    """

    try:
        with open(BASELINE_FILE, "r", encoding="utf-8") as file:
            baseline_data = json.load(file)

        if not isinstance(baseline_data, dict):
            raise ValueError("Invalid baseline structure.")

        files = baseline_data.get("files")

        if not isinstance(files, dict) or not files:
            raise ValueError("Baseline contains no valid file records.")

        for file_path, details in files.items():

            if not isinstance(details, dict):
                raise ValueError(f"Invalid record: {file_path}")

            file_hash = details.get("sha256")
            content = details.get("content")

            if not isinstance(file_hash, str):
                raise ValueError(f"Invalid hash: {file_path}")

            if (
                len(file_hash) != 64
                or any(c not in "0123456789abcdefABCDEF"
                       for c in file_hash)
            ):
                raise ValueError(f"Invalid SHA-256 hash: {file_path}")

            if content is not None and not isinstance(content, str):
                raise ValueError(f"Invalid content: {file_path}")

        return files

    except (
        json.JSONDecodeError,
        PermissionError,
        OSError,
        ValueError
    ) as error:
        print(f"Error loading baseline: {error}")
        return None


# --------------------------------------------------
# AVALANCHE EFFECT ANALYSIS
# --------------------------------------------------

def analyze_avalanche_effect(old_hash, new_hash):
    """
    Compare the bits of two SHA-256 hash values.

    Args:
        old_hash (str): Original SHA-256 hash.
        new_hash (str): Updated SHA-256 hash.

    Returns:
        dict: Different bit count and percentage.
    """

    old_bits = bin(int(old_hash, 16))[2:].zfill(256)
    new_bits = bin(int(new_hash, 16))[2:].zfill(256)

    different_bits = sum(
        bit1 != bit2
        for bit1, bit2 in zip(old_bits, new_bits)
    )

    total_bits = 256
    percentage = (different_bits / total_bits) * 100

    return {
        "different_bits": different_bits,
        "total_bits": total_bits,
        "percentage": round(percentage, 2)
    }


# --------------------------------------------------
# FILE COMPARISON
# --------------------------------------------------

def compare_files(baseline_files, current_files):
    """
    Compare original and current file records.

    Detects modified, unchanged, new, and deleted files.

    Args:
        baseline_files (dict): Original file records.
        current_files (dict): Current file records.

    Returns:
        dict: Complete file comparison results.
    """

    results = {
        "modified": {},
        "unchanged": [],
        "new": {},
        "deleted": {}
    }

    # Check existing and modified files
    for file_path, current_data in current_files.items():

        if file_path in baseline_files:

            original_data = baseline_files[file_path]

            if original_data["sha256"] != current_data["sha256"]:

                old_content = original_data.get("content")
                new_content = current_data.get("content")

                if (
                    isinstance(old_content, str)
                    and isinstance(new_content, str)
                ):
                    differences = list(difflib.unified_diff(
                        old_content.splitlines(),
                        new_content.splitlines(),
                        fromfile="Original Content",
                        tofile="Updated Content",
                        lineterm=""
                    ))
                else:
                    differences = [
                        "Text comparison unavailable for binary content."
                    ]

                results["modified"][file_path] = {
                    "old_content": old_content,
                    "new_content": new_content,
                    "old_hash": original_data["sha256"],
                    "new_hash": current_data["sha256"],
                    "differences": differences,
                    "avalanche": analyze_avalanche_effect(
                        original_data["sha256"],
                        current_data["sha256"]
                    )
                }

            else:
                results["unchanged"].append(file_path)

        else:
            results["new"][file_path] = current_data

    # Identify deleted files
    for file_path, original_data in baseline_files.items():

        if file_path not in current_files:
            results["deleted"][file_path] = original_data

    return results


# --------------------------------------------------
# REPORT GENERATION
# --------------------------------------------------

def save_report(results):
    """
    Generate and save a JSON integrity report.

    Args:
        results (dict): File comparison results.

    Returns:
        str or None: Report path if successful.
    """

    try:
        os.makedirs(REPORT_FOLDER, exist_ok=True)

        timestamp = datetime.now().astimezone()

        report_data = {
            "generated_at": timestamp.isoformat(),
            "summary": {
                "modified": len(results["modified"]),
                "unchanged": len(results["unchanged"]),
                "new": len(results["new"]),
                "deleted": len(results["deleted"])
            },
            "details": results
        }

        report_name = (
            f"integrity_report_"
            f"{timestamp.strftime('%Y%m%d_%H%M%S_%f')}.json"
        )

        report_path = os.path.join(
            REPORT_FOLDER, report_name
        )

        with open(report_path, "w", encoding="utf-8") as file:
            json.dump(report_data, file, indent=4)

        print(f"\nReport saved: {report_path}")

        return report_path

    except (PermissionError, OSError, TypeError) as error:
        print(f"Error saving report: {error}")
        return None


# --------------------------------------------------
# DISPLAY RESULTS
# --------------------------------------------------

def display_results(results):
    """
    Display file integrity comparison results.

    Shows modified, unchanged, new, and deleted files.
    """

    print("\n" + "=" * 65)
    print("             FILEWATCH INTEGRITY REPORT")
    print("=" * 65)

    # Modified files
    for file_path, details in results["modified"].items():

        print(f"\n[MODIFIED] {file_path}")

        print(f"Original SHA-256: {details['old_hash']}")
        print(f"Current SHA-256:  {details['new_hash']}")

        avalanche = details["avalanche"]

        print("\nAVALANCHE EFFECT ANALYSIS")

        print(
            f"Different bits: "
            f"{avalanche['different_bits']} / "
            f"{avalanche['total_bits']}"
        )

        print(f"Bit difference: {avalanche['percentage']}%")

        print("\nContent differences:")

        for line in details["differences"]:
            print(line)

    # Unchanged files
    for file_path in results["unchanged"]:
        print(f"\n[UNCHANGED] {file_path}")

    # New files
    for file_path, details in results["new"].items():

        print(f"\n[NEW] {file_path}")
        print(f"SHA-256: {details['sha256']}")

    # Deleted files
    for file_path, details in results["deleted"].items():

        print(f"\n[DELETED] {file_path}")
        print(f"Original SHA-256: {details['sha256']}")

    # Summary
    print("\n" + "-" * 65)
    print("SUMMARY")
    print("-" * 65)

    print(f"Modified files:  {len(results['modified'])}")
    print(f"Unchanged files: {len(results['unchanged'])}")
    print(f"New files:       {len(results['new'])}")
    print(f"Deleted files:   {len(results['deleted'])}")

    print("=" * 65)


# --------------------------------------------------
# MAIN FUNCTION

def main():
    """Main entry point for FileWatch CLI."""

    parser = argparse.ArgumentParser(
        description="FileWatch - File Integrity Monitoring System"
    )

    parser.add_argument(
        "command",
        choices=["baseline", "check", "watch"],
        help="Create baseline, check integrity, or monitor continuously"
    )

    parser.add_argument(
        "folder",
        help="Folder to monitor"
    )

    parser.add_argument(
        "--interval",
        type=int,
        default=5,
        help="Monitoring interval in seconds (default: 5)"
    )

    args = parser.parse_args()

    folder_path = os.path.abspath(args.folder)

    if not os.path.isdir(folder_path):
        parser.error(f"Folder does not exist: {folder_path}")

    ignore_patterns = load_config()

    print("\nStarting FileWatch...")
    print("=" * 65)

    if args.command == "baseline":

        try:
            current_files = scan_directory(
                folder_path, ignore_patterns
            )
        except OSError as error:
            print(f"Scanning failed: {error}")
            return

        if not current_files:
            print("No readable files found. Baseline not created.")
            return

        if save_baseline(current_files):
            print("Baseline initialization completed.")

    elif args.command == "check":

        if not os.path.isfile(BASELINE_FILE):
            print("Error: Baseline not found. Run baseline command first.")
            return

        baseline_files = load_baseline()

        if baseline_files is None:
            print("Error: Baseline is invalid.")
            return

        try:
            current_files = scan_directory(
                folder_path, ignore_patterns
            )
        except OSError as error:
            print(f"Scanning failed: {error}")
            print("Comparison cancelled.")
            return

        results = compare_files(baseline_files, current_files)

        display_results(results)
        save_report(results)

    elif args.command == "watch":

        watch_directory(
            folder_path,
            interval=args.interval
        )



# --------------------------------------------------
# CONTINUOUS MONITORING
# --------------------------------------------------

def watch_directory(folder_path, interval=5):
    """
    Continuously monitor a directory for file changes.

    Compare each scan with the previous scan.
    Log and display alerts for detected changes.
    """

    if interval <= 0:
        raise ValueError("Monitoring interval must be greater than zero.")

    ignore_patterns = load_config()

    print("\nFileWatch continuous monitoring started.")
    print(f"Monitoring folder: {folder_path}")
    print(f"Check interval: {interval} seconds")
    print("Press Ctrl+C to stop monitoring.")
    print("=" * 65)

    try:
        # Create initial snapshot
        previous_files = scan_directory(
            folder_path, ignore_patterns
        )

        logging.info("Monitoring started: %s", folder_path)

        while True:

            time.sleep(interval)

            # Take a new snapshot
            current_files = scan_directory(
                folder_path, ignore_patterns
            )

            # Compare previous and current snapshots
            results = compare_files(
                previous_files, current_files
            )

            # Detect modified files
            for file_path in results["modified"]:
                log_file_change("MODIFIED", file_path)

            # Detect new files
            for file_path in results["new"]:
                log_file_change("NEW FILE", file_path)

            # Detect deleted files
            for file_path in results["deleted"]:
                log_file_change("DELETED", file_path)

            # Update snapshot for the next monitoring cycle
            previous_files = current_files

    except KeyboardInterrupt:
        logging.info("Monitoring stopped by user.")
        print("\nFileWatch monitoring stopped safely.")



if __name__ == "__main__":
    main()
