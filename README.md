# FileWatch – File Integrity Monitoring System

FileWatch is a Python-based File Integrity Monitoring (FIM) tool that uses SHA-256 cryptographic hashing to monitor files and detect unexpected changes in a controlled environment.

The project demonstrates file integrity monitoring through baseline creation, directory scanning, change detection, continuous monitoring, and event logging.

## Features

- **SHA-256 Hashing:** Calculates SHA-256 hashes using chunk-based file reading.
- **Baseline Management:** Stores trusted file information in JSON format.
- **Modification Detection:** Identifies modified files.
- **New File Detection:** Detects newly added files.
- **Deleted File Detection:** Identifies deleted files.
- **Unchanged File Detection:** Confirms files whose hashes remain identical.
- **Nested Directory Scanning:** Scans files inside subdirectories.
- **Content Comparison:** Displays differences between original and updated text files.
- **Avalanche Effect Analysis:** Measures changed bits between SHA-256 hashes.
- **Binary File Support:** Calculates hashes for text and binary files.
- **JSON Reports:** Generates timestamped integrity reports.
- **Continuous Monitoring:** Automatically checks a directory at configurable intervals.
- **Event Logging:** Records detected changes with timestamps in `filewatch.log`.
- **Terminal Alerts:** Displays alerts when file changes are detected.
- **Ignore Patterns:** Excludes configured files and directories using `config.json`.
- **Error Handling:** Skips inaccessible files and logs scanning errors.
- **Graceful Shutdown:** Supports clean termination using Ctrl+C.
- **Unit Testing:** Includes nine automated pytest tests.

## Technologies Used

- Python 3
- SHA-256 (`hashlib`)
- `os`
- `json`
- `argparse`
- `difflib`
- `datetime`
- `time`
- `logging`
- `fnmatch`
- pytest
- Linux (Kali Linux)
- Git and GitHub

## Project Structure

```text
filewatch-file-integrity-monitor/
│
├── src/
│   └── filewatch.py
│
├── tests/
│   └── test_filewatch.py
│
├── test_folder/
│   ├── network.txt
│   ├── notes.txt
│   ├── security.txt
│   ├── system.txt
│   └── users.txt
│
├── config.json
├── requirements.txt
├── .gitignore
├── README.md
│
├── baseline.json       # Generated locally
├── filewatch.log       # Generated locally
└── reports/            # Generated locally
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/fitawan/filewatch-file-integrity-monitor.git
```

### 2. Navigate to the project directory

```bash
cd filewatch-file-integrity-monitor
```

### 3. Create a virtual environment

```bash
python3 -m venv venv
```

### 4. Activate the virtual environment

On Linux:

```bash
source venv/bin/activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

## Usage

FileWatch supports three main commands.

### 1. Create a baseline

```bash
python3 src/filewatch.py baseline test_folder
```

This command scans the target directory, calculates SHA-256 hashes, and saves the initial file information in `baseline.json`.

### 2. Check file integrity

```bash
python3 src/filewatch.py check test_folder
```

Compares current file information against the saved baseline and generates an integrity report.

### 3. Start continuous monitoring

```bash
python3 src/filewatch.py watch test_folder
```

By default, FileWatch checks the directory every five seconds.

A custom monitoring interval can be specified:

```bash
python3 src/filewatch.py watch test_folder --interval 10
```

This checks the directory every ten seconds.

Press `Ctrl+C` to stop monitoring safely.

## Configuration

FileWatch uses `config.json` to define ignored file and directory patterns.

Example:

```json
{
    "ignore_patterns": [
        "*.tmp",
        ".git",
        "__pycache__",
        "venv",
        ".pytest_cache"
    ]
}
```

Matching files and directories are excluded from scanning and change alerts.

## Continuous Monitoring and Alerts

The `watch` command implements polling-based continuous monitoring.

The monitoring process:

1. Creates an initial file snapshot.
2. Waits for the configured interval.
3. Scans the directory again.
4. Compares the latest snapshot with the previous snapshot.
5. Detects modified, new, and deleted files.
6. Records detected changes in `filewatch.log`.
7. Displays terminal alerts.
8. Updates the snapshot for the next monitoring cycle.

Example terminal alerts:

```text
[FILEWATCH ALERT] MODIFIED: notes.txt
[FILEWATCH ALERT] NEW FILE: watch_test.txt
[FILEWATCH ALERT] DELETED: watch_test.txt
```

## Event Logging

FileWatch uses Python's built-in `logging` module to record monitoring events.

Example `filewatch.log`:

```text
2026-12-22 03:36:51 - INFO - Monitoring started
2026-12-22 03:38:22 - INFO - MODIFIED: notes.txt
```

Log entries include timestamps and event information.

## Error Handling

FileWatch handles individual file access errors during scanning.

- Unreadable files are skipped.
- Missing files encountered during scanning are handled.
- Directory scanning errors are logged.
- The monitoring loop continues when individual files cannot be accessed.

## How It Works

**Step 1 – Directory Scanning**

FileWatch scans the target directory and calculates SHA-256 hashes.

**Step 2 – Baseline Creation**

The initial file information is stored in `baseline.json`.

**Step 3 – Change Detection**

The `check` command compares current file information against the saved baseline.

**Step 4 – Continuous Monitoring**

The `watch` command repeatedly scans the directory and compares consecutive snapshots.

**Step 5 – Logging and Alerts**

Detected changes are recorded in `filewatch.log` and displayed as terminal alerts.

**Step 6 – Automated Testing**

Pytest verifies hashing, scanning, change detection, ignore patterns, error handling, and monitoring interval validation.

## Example Output

```text
FileWatch continuous monitoring started.

Monitoring folder: test_folder
Check interval: 5 seconds

[FILEWATCH ALERT] MODIFIED: notes.txt
[FILEWATCH ALERT] NEW FILE: watch_test.txt
[FILEWATCH ALERT] DELETED: watch_test.txt

FileWatch monitoring stopped safely.
```

*Illustrative output. Actual results depend on monitored files.*

## Unit Testing

FileWatch includes nine automated unit tests.

| Test | Description |
|---|---|
| SHA-256 hashing | Verifies correct hash calculation |
| Nested directory scanning | Checks nested files |
| Change detection | Tests modified, new, and deleted files |
| Unchanged detection | Verifies identical files |
| Baseline storage | Tests saving and loading baseline |
| Ignore patterns | Verifies temporary files are excluded |
| Nested ignore matching | Tests ignored directories and paths |
| Unreadable file handling | Verifies inaccessible files are skipped |
| Invalid monitoring interval | Tests interval validation |

Run all tests:

```bash
pytest -v
```

**Verified test result: 9 passed.**

## Limitations

- Designed for local educational demonstrations, not enterprise-scale monitoring.
- Uses polling rather than operating-system file-system event notifications.
- Detection occurs at the configured polling interval.
- The baseline is stored locally and should be protected against unauthorized modification.
- The tool does not automatically prevent file modifications.
- Text comparisons depend on readable text content.
- Error handling does not guarantee recovery from every possible directory-level access failure.
- Not designed as a production security monitoring solution.

## Ethical and Legal Disclaimer

FileWatch is developed for educational and defensive cybersecurity purposes.

It is intended to monitor files and directories that you own or have explicit permission to monitor.

Unauthorized monitoring, access, or modification of files and systems may violate applicable laws.

All demonstrations should be performed in your own controlled environment.

## Author

**Abdul Samad**

- GitHub: [@fitawan](https://github.com/fitawan)
- LinkedIn: [Abdul Samad](https://www.linkedin.com/in/abdul-samad5)

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.

## Acknowledgment

This project was developed as part of cybersecurity learning and portfolio development, with AI assistance used for guidance, code review, debugging, and documentation.

---

*FileWatch – A practical Python project focused on File Integrity Monitoring, cryptographic hashing, continuous monitoring, and defensive cybersecurity.*
