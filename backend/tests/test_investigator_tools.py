
from pathlib import Path

from app.agents.nodes.investigator import (
    _file_metadata_and_hash,
    _paths_from_alert,
    _collect_clamav,
    _collect_baseline,
)

# 1. Create a harmless test file
test_file = Path("sandbox/test_document.txt")
test_file.parent.mkdir(parents=True, exist_ok=True)
test_file.write_text(
    "This is a harmless test document for AntiRansomware."
)

# 2. Test metadata and SHA-256
print("\n--- FILE METADATA ---")
metadata = _file_metadata_and_hash(str(test_file))
print(metadata)

assert metadata["available"] is True
assert metadata["hash_status"] == "computed"
assert len(metadata["sha256"]) == 64

# 3. Test path extraction
print("\n--- PATH EXTRACTION ---")

fake_alert = {
    "sample_events": [
        {"path": str(test_file), "dest_path": None},
        {"path": str(test_file), "dest_path": "sandbox/renamed.txt"},
    ]
}

paths = _paths_from_alert(fake_alert)
print(paths)

assert len(paths) == 2

# 4. Test ClamAV integration
print("\n--- CLAMAV ---")
clamav_result = _collect_clamav([str(test_file)])
print(clamav_result)

# 5. Test baseline integration
print("\n--- BASELINE ---")
baseline_result = _collect_baseline([str(test_file)])
print(baseline_result)

print("\nAll basic tool tests completed!")
