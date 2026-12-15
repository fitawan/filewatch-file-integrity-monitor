# FileWatch – File Integrity Monitoring System

FileWatch is a Python-based File Integrity Monitoring (FIM) tool that uses SHA-256 cryptographic hashing to monitor files and detect unexpected changes in a controlled test environment.

The project demonstrates how file integrity can be monitored by creating a baseline of file hashes and comparing subsequent directory scans against that saved reference.

## Features

- **SHA-256 Hashing:** Calculates SHA-256 hashes using chunk-based file reading.
- **Baseline Management:** Creates and stores a baseline of monitored files in JSON format.
- **Modification Detection:** Identifies files whose contents have changed.
- **New File Detection:** Detects newly added files.
- **Deleted File Detection:** Identifies files missing from the saved baseline.
- **Unchanged File Detection:** Confirms files whose hashes remain identical.
- **Nested Directory Scanning:** Scans files inside the target directory and its subdirectories.
- **Content Comparison:** Displays differences between original and updated text files.
- **Avalanche Effect Analysis:** Measures the number and percentage of changed bits between two SHA-256 hashes.
- **Binary File Support:** Calculates hashes for both text and binary files.
- **JSON Reports:** Generates timestamped integrity reports.
- **Command-Line Interface:** Supports separate `baseline` and `check` commands.
- **Unit Testing:** Includes automated tests using pytest.

## Technologies Used

- Python 3
- SHA-256 (`hashlib`)
- `os`
- `json`
- `argparse`
- `difflib`
- `datetime`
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
├── reports/              # Generated locally
├── baseline.json         # Generated locally
├── requirements.txt
├── .gitignore
└── README.md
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

FileWatch provides two main commands.

### 1. Create a baseline

Run this command to scan the target directory and save its initial state:

```bash
python3 src/filewatch.py baseline test_folder
```

The program calculates file hashes and stores the baseline in `baseline.json`.

### 2. Check file integrity

Run this command to compare the current directory against the saved baseline:

```bash
python3 src/filewatch.py check test_folder
```

FileWatch identifies modified, unchanged, newly added, and deleted files.

### 3. Run automated tests

Execute the test suite using:

```bash
pytest -v
```

The project includes five automated unit tests.

## How It Works

**Step 1 – Directory Scanning**

FileWatch walks through the target directory, including nested folders, and calculates SHA-256 hashes for readable files.

**Step 2 – Baseline Creation**

The `baseline` command saves the initial file information in `baseline.json`.

**Step 3 – Change Detection**

The `check` command compares the current directory snapshot against the saved baseline.

It identifies:

- Modified files
- Unchanged files
- Newly created files
- Deleted files

**Step 4 – Integrity Reporting**

FileWatch displays the comparison results in the terminal and generates a timestamped JSON report inside the `reports/` directory.

**Step 5 – Automated Testing**

Pytest verifies the hashing, directory scanning, change detection, unchanged-file detection, and baseline storage functionality.

## Example Output

```text
FILEWATCH INTEGRITY REPORT

[MODIFIED] notes.txt
[UNCHANGED] network.txt
[NEW] documents/report.txt
[DELETED] old_file.txt

SUMMARY

Modified files:  1
Unchanged files: 1
New files:       1
Deleted files:   1
```

*Illustrative output. Actual results depend on the monitored files and saved baseline.*

## Unit Testing

FileWatch includes five automated tests:

| Test | Description |
|---|---|
| SHA-256 hashing | Verifies correct hash calculation |
| Nested directory scanning | Checks files in subdirectories |
| Change detection | Tests added, modified, deleted and unchanged files |
| Unchanged detection | Verifies identical files remain unchanged |
| Baseline storage | Tests saving and loading baseline data |

Run all tests:

```bash
pytest -v
```

**Verified test result:** 5 passed.

## Reports

Each integrity check generates a timestamped JSON report containing:

- Report generation timestamp
- Summary of detected changes
- Original and updated SHA-256 hashes
- Original and updated text content where available
- Text differences
- Avalanche Effect analysis

Reports and baseline data are stored locally and excluded from Git tracking.

## Limitations

- The tool is designed for local educational demonstrations, not enterprise-scale monitoring.
- File integrity checks are performed when the user runs the `check` command; monitoring is not continuous.
- The baseline is stored locally and should be protected against unauthorized modification.
- The tool does not automatically prevent changes to monitored files.
- Text comparisons depend on readable text content.
- The project has not been designed as a production security monitoring solution.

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

*FileWatch – A practical Python project focused on File Integrity Monitoring, cryptographic hashing, and defensive cybersecurity.*
