# FileWatch – File Integrity Monitoring System

FileWatch is a Python-based File Integrity Monitoring (FIM) tool that uses SHA-256 cryptographic hashing to monitor files and detect unauthorized or unexpected changes in a controlled test environment.

The project demonstrates how file integrity can be monitored by comparing current file hashes against a previously saved baseline.

## Features

- **SHA-256 Hashing:** Calculates SHA-256 hashes using chunk-based file reading.
- **Baseline Management:** Creates and stores an initial baseline of monitored files.
- **Modification Detection:** Identifies files whose contents have changed.
- **New File Detection:** Detects newly added files.
- **Deleted File Detection:** Identifies files missing from the original baseline.
- **Unchanged File Detection:** Confirms files whose hashes remain identical.
- **Content Comparison:** Displays differences between original and updated text files.
- **Avalanche Effect Analysis:** Measures the number and percentage of changed bits between two SHA-256 hashes.
- **Binary File Support:** Calculates hashes for both text and binary files.
- **JSON Reports:** Generates timestamped integrity reports.

## Technologies Used

- Python 3
- hashlib
- os
- json
- difflib
- datetime
- Linux (Kali Linux)

## Project Structure

```text
filewatch-file-integrity-monitor/
│
├── test_folder/
│   ├── network.txt
│   ├── notes.txt
│   ├── security.txt
│   ├── system.txt
│   └── users.txt
│
├── src/
│   └── filewatch.py
│
├── reports/
│
├── baseline.json
└── README.md
```

## Installation and Setup

**1. Clone the repository**

```bash
git clone https://github.com/fitawan/filewatch-file-integrity-monitor.git
```

**2. Navigate to the project directory**

```bash
cd filewatch-file-integrity-monitor
```

**3. Run FileWatch**

```bash
python3 src/filewatch.py
```

No external Python packages are required. FileWatch uses Python standard library modules.

## How It Works

**Step 1 – Initial Baseline**

On the first execution, FileWatch scans the configured `test_folder`, calculates SHA-256 hashes, and saves file information in `baseline.json`.

**Step 2 – File Monitoring**

On subsequent executions, FileWatch compares current file hashes against the saved baseline.

**Step 3 – Change Detection**

The program identifies:

- Modified files
- Unchanged files
- Newly created files
- Deleted files

**Step 4 – Integrity Reporting**

FileWatch displays the results in the terminal and generates a timestamped JSON report inside the `reports/` directory.

## Example Output

```text
FILEWATCH INTEGRITY REPORT

[MODIFIED] test_folder/notes.txt

Original SHA-256: <original_hash>
Current SHA-256:  <updated_hash>

[UNCHANGED] test_folder/network.txt
[UNCHANGED] test_folder/security.txt
[UNCHANGED] test_folder/system.txt
[UNCHANGED] test_folder/users.txt

SUMMARY

Modified files:  1
Unchanged files: 4
New files:       0
Deleted files:   0
```

*Hashes and results above are illustrative; actual output depends on the files being monitored.*

## Reports

Each monitoring execution generates a JSON report containing:

- Report generation timestamp
- Summary of detected changes
- Original and updated SHA-256 hashes
- Original and updated text content where available
- Text differences
- Avalanche Effect analysis

## Ethical and Legal Disclaimer

FileWatch is developed for educational and defensive cybersecurity purposes.

This tool is intended to monitor files and directories that you own or have explicit permission to monitor.

Unauthorized monitoring, access, or modification of files and systems may violate applicable laws.

The project uses a local test folder for demonstration and learning purposes.

## Author

**Abdul Samad**

- GitHub: [@fitawan](https://github.com/fitawan)
- LinkedIn: [Abdul Samad](https://www.linkedin.com/in/abdul-samad5)

---

Developed as a cybersecurity learning project focused on File Integrity Monitoring and Python automation.
