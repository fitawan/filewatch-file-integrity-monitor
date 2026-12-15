import hashlib
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import filewatch


def test_hash_file_returns_correct_sha256(tmp_path):
    # Arrange: create a temporary file
    test_file = tmp_path / "sample.txt"
    test_file.write_text("Hello FileWatch")

    # Act: calculate the hash using FileWatch
    actual_hash = filewatch.hash_file(str(test_file))

    # Assert: compare it with Python's hashlib result
    expected_hash = hashlib.sha256(
        b"Hello FileWatch"
    ).hexdigest()

    assert actual_hash == expected_hash
def test_scan_directory_includes_nested_files(tmp_path):
    # Create a main file
    main_file = tmp_path / "main.txt"
    main_file.write_text("Main file")

    # Create a nested folder and file
    nested_folder = tmp_path / "documents"
    nested_folder.mkdir()

    nested_file = nested_folder / "report.txt"
    nested_file.write_text("Nested file")

    # Scan the temporary directory
    result = filewatch.scan_directory(str(tmp_path))

    # Verify both files are included
    assert "main.txt" in result
    assert "documents/report.txt" in result

def test_compare_files_detects_all_changes():
    import hashlib

    def make_hash(content):
        return hashlib.sha256(content.encode()).hexdigest()

    baseline = {
        "modified.txt": {
            "content": "Old content",
            "sha256": make_hash("Old content")
        },
        "deleted.txt": {
            "content": "Deleted content",
            "sha256": make_hash("Deleted content")
        },
        "unchanged.txt": {
            "content": "Same content",
            "sha256": make_hash("Same content")
        }
    }

    current = {
        "modified.txt": {
            "content": "New content",
            "sha256": make_hash("New content")
        },
        "added.txt": {
            "content": "New file",
            "sha256": make_hash("New file")
        },
        "unchanged.txt": {
            "content": "Same content",
            "sha256": make_hash("Same content")
        }
    }

    results = filewatch.compare_files(baseline, current)

    assert "modified.txt" in results["modified"]
    assert "added.txt" in results["new"]
    assert "deleted.txt" in results["deleted"]
    assert "unchanged.txt" in results["unchanged"]
def test_compare_files_detects_unchanged_files():
    import hashlib

    content = "FileWatch is working correctly"
    file_hash = hashlib.sha256(content.encode()).hexdigest()

    baseline = {
        "notes.txt": {
            "content": content,
            "sha256": file_hash
        }
    }

    current = {
        "notes.txt": {
            "content": content,
            "sha256": file_hash
        }
    }

    results = filewatch.compare_files(baseline, current)

    assert "notes.txt" in results["unchanged"]
    assert len(results["modified"]) == 0
    assert len(results["new"]) == 0
    assert len(results["deleted"]) == 0

def test_save_and_load_baseline(tmp_path, monkeypatch):
    import hashlib

    # Create a temporary baseline file location
    temporary_baseline = tmp_path / "baseline.json"

    # Redirect FileWatch baseline location
    monkeypatch.setattr(
        filewatch, "BASELINE_FILE", str(temporary_baseline)
    )

    # Prepare sample file data
    content = "Testing baseline storage"
    file_hash = hashlib.sha256(content.encode()).hexdigest()

    test_data = {
        "sample.txt": {
            "content": content,
            "sha256": file_hash
        }
    }

    # Save the baseline
    saved = filewatch.save_baseline(test_data)
    assert saved is True

    # Load the saved baseline
    loaded = filewatch.load_baseline()

    # Verify the loaded data
    assert loaded == test_data
