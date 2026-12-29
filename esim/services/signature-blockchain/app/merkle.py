import hashlib
from typing import List


def hash_pair(a: str, b: str) -> str:
    """Hash two hex strings together with SHA-256."""
    return hashlib.sha256((a + b).encode()).hexdigest()


def merkle_root(hashes: List[str]) -> str:
    """
    Compute the Merkle root of a list of hex hash strings.
    Duplicates the last node when the list length is odd.
    """
    if not hashes:
        raise ValueError("Cannot compute Merkle root of empty list")

    if len(hashes) == 1:
        return hashes[0]

    new_level = []
    for i in range(0, len(hashes), 2):
        left = hashes[i]
        right = hashes[i + 1] if i + 1 < len(hashes) else left
        new_level.append(hash_pair(left, right))

    return merkle_root(new_level)


def merkle_proof(hashes: List[str], index: int) -> List[dict]:
    """
    Return the Merkle proof (sibling path) for the hash at `index`.
    Each step is {"hash": ..., "direction": "left"|"right"}.
    """
    proof = []

    def _build(level: List[str], idx: int):
        if len(level) == 1:
            return
        new_level = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            new_level.append(hash_pair(left, right))

        if idx % 2 == 0:
            sibling_idx = idx + 1 if idx + 1 < len(level) else idx
            proof.append({"hash": level[sibling_idx], "direction": "right"})
        else:
            proof.append({"hash": level[idx - 1], "direction": "left"})

        _build(new_level, idx // 2)

    _build(hashes, index)
    return proof
