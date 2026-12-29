import hashlib


def sha256_file(file_path: str) -> str:
    """Compute SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(4096):
            h.update(chunk)
    return h.hexdigest()


def sha256_string(value: str) -> str:
    """Compute SHA-256 hash of a string."""
    return hashlib.sha256(value.encode()).hexdigest()
