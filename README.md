# rmlint + persistence

A fast, hash‑based duplicate‑file scanner inspired by **[rmlint](https://github.com/sahib/rmlint)**, but with one major difference:
**it remembers files it processes**.

Even if a file is later deleted, moved, or cleaned up, this tool will still detect future duplicates of that file. This makes it ideal for long‑term archival workflows, incremental ingestion pipelines, and large media libraries where duplicates may appear months or years apart.

---

## ✨ Features

- **Persistent deduplication**
  Stores hashes of previously‑seen files in `processed files.json`, allowing future scans to detect duplicates even if the originals no longer exist.

- **Two‑stage hashing for speed**
  1. Size + first‑chunk hash
  2. Full‑file hash only when needed
  This dramatically reduces unnecessary disk reads.

- **Automatic duplicate removal**
  Duplicate files are deleted immediately unless `testing=True`.

- **Automatic directory cleanup**
  Empty directories are removed after processing.

- **Progress bars + logging**
  Uses `tqdm` and Python’s logging system for clear, real‑time feedback.

- **Safe output handling**
  Unique files are moved to the configured output directory, preserving folder structure.

---

## 📁 How It Works

### 1. Quick Pass (Fast Deduplication)

The `quick_pass()` function performs a multi‑stage scan:

- Group files by size
- Hash only the first chunk of each file
- Hash full files only when necessary
- Delete duplicates immediately
- Return a dictionary of unique `(size, full_hash) → file` entries

This stage is optimized for speed and minimizes disk reads.

---

### 2. Main Pass (Persistent Deduplication)

The `main_pass()` function compares newly‑scanned files against the persistent database:

- Loads `processed files.json`
- Deletes files whose hash already exists
- Adds new unique hashes to the database
- Moves unique files to the output directory

This is what gives the tool its *persistent memory*.

---

### 3. Cleanup

The `cleanup_empty()` step removes empty directories left behind after duplicate deletion.

---

## 📦 Installation

Clone the repository and install dependencies:

```bash
pip install tqdm
```
No other external packages are required.

---

## 🚀 Usage

Edit the configuration variables at the top of the script:

```python
# Folder to scan
folder = ""
# Folder to move scanned unique files to
output = ""
# File to store hashes in
known_hashes = "processed files.json"

# Testing toggle (no delete or move)
testing = False

# Hide names toggle (show only hashed names)
hide_names = False
```

Then run the script:
```bash
python rmlint.py
```

### Important Notes
- Output must not be inside the input folder (the script enforces this).

- When testing=True, no files are deleted or moved.

- When hide_names=True, logs will anonymize filenames using MD5.

---

## 🧠 Persistence Model

The file processed files.json stores hashes in this structure:
```json
{
  "12345": ["abc123...", "def456..."],
  "98765": ["zzz999..."]
}
```

Where:

    Keys = file sizes

    Values = list of full SHA‑1 hashes

This allows extremely fast lookups and avoids re‑hashing historical files.
