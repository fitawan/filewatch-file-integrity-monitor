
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
from datetime import datetime


# --------------------------------------------------
# PROJECT CONFIGURATION
# --------------------------------------------------

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TEST_FOLDER = os.path.join(BASE_DIR, "test_folder")
BASELINE_FILE = os.path.join(BASE_DIR, "baseline.json")
REPORT_FOLDER = os.path.join(BASE_DIR, "reports")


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


# --------------------------------------------------
# DIRECTORY SCANNING
# --------------------------------------------------

def scan_directory(folder_path):
    """
    Scan the monitoring directory and collect file data.

    Supports hashing both text and binary files.
    Text content is stored when UTF-8 decoding succeeds.

    Args:
        folder_path (str): Directory path to scan.

    Returns:
        dict: File paths mapped to their content and hashes.

    Raises:
        OSError: If a file or directory cannot be scanned.
    """

    file_data = {}

    def handle_walk_error(error):
        raise error

    for root, directories, files in os.walk(
        folder_path, onerror=handle_walk_error
    ):
        directories.sort()
        files.sort()

        for filename in files:
            file_path = os.path.join(root, filename)

            file_hash = hash_file(file_path)

            if file_hash is None:
                raise OSError(
                    f"Unable to calculate hash for {file_path}"
                )

            try:
                with open(file_path, "rb") as file:
                    raw_content = file.read()

            except (PermissionError, OSError) as error:
                raise OSError(
                    f"Unable to read {file_path}: {error}"
                ) from error

            try:
                content = raw_content.decode("utf-8")
            except UnicodeDecodeError:
                content = None

            relative_path = os.path.relpath(
                file_path, BASE_DIR
            )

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
# --------------------------------------------------

def main():
    """
    Main entry point of FileWatch.

    Creates the initial baseline on the first run.
    Later runs compare current files with the baseline
    and generate integrity reports.
    """

    print("\nStarting FileWatch...")
    print("=" * 65)

    # Verify monitoring directory
    if not os.path.isdir(TEST_FOLDER):
        print(f"Error: Test folder not found: {TEST_FOLDER}")
        return

    # Verify baseline path
    if os.path.exists(BASELINE_FILE) and not os.path.isfile(BASELINE_FILE):
        print("Error: baseline.json exists but is not a regular file.")
        return

    # Scan directory completely before comparing
    try:
        current_files = scan_directory(TEST_FOLDER)

    except OSError as error:
        print(f"Scanning failed: {error}")
        print("Comparison cancelled to avoid incorrect results.")
        return

    # First run: create baseline
    if (
        not os.path.exists(BASELINE_FILE)
        or os.path.getsize(BASELINE_FILE) == 0
    ):

        if not current_files:
            print("No readable files found. Baseline not created.")
            return

        if save_baseline(current_files):

            print("\nINITIAL BASELINE")
            print("-" * 65)

            for file_path, details in current_files.items():

                print(f"\nFile: {file_path}")
                print(f"SHA-256: {details['sha256']}")

            print("\nBaseline initialization completed.")

        return

    # Load original baseline
    baseline_files = load_baseline()

    if baseline_files is None:
        print("Error: Baseline is invalid.")
        print("Please check baseline.json before continuing.")
        return

    # Compare files
    results = compare_files(
        baseline_files,
        current_files
    )

    # Display and save report
    display_results(results)
    save_report(results)


# --------------------------------------------------
# PROGRAM ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":
    main()
