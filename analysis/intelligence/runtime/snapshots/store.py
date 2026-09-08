"""
Local, file-based persistence for RuntimeSnapshots. No database -- matches
ECDAT's local-first philosophy and the existing to_json()/from_json() pattern
used throughout the other layers.
"""

from pathlib import Path
from typing import List, Optional, Tuple, Union

from analysis.intelligence.contracts.runtime_contract import RuntimeSnapshot

DEFAULT_SNAPSHOT_ROOT = ".ecdat/snapshots"


class SnapshotStore:
    """Saves/loads RuntimeSnapshots as JSON files under a root directory."""

    def __init__(self, root: Union[Path, str] = DEFAULT_SNAPSHOT_ROOT):
        self.root = Path(root)

    def save(self, snapshot: RuntimeSnapshot) -> Path:
        """Write snapshot to <root>/<captured_at>_<snapshot_id>.json, creating root as needed."""
        self.root.mkdir(parents=True, exist_ok=True)
        # ISO-8601 timestamps sort lexicographically in chronological order;
        # ':' is sanitized for filesystem portability.
        safe_timestamp = snapshot.captured_at.replace(":", "-")
        path = self.root / f"{safe_timestamp}_{snapshot.snapshot_id}.json"
        path.write_text(snapshot.to_json(), encoding="utf-8")
        return path

    def load(self, path: Union[Path, str]) -> RuntimeSnapshot:
        """Read a RuntimeSnapshot back from a JSON file."""
        return RuntimeSnapshot.from_json(Path(path).read_text(encoding="utf-8"))

    def list_snapshots(self) -> List[Path]:
        """All snapshot files under root, sorted chronologically by filename."""
        if not self.root.exists():
            return []
        return sorted(self.root.glob("*.json"))

    def latest_two(self) -> Optional[Tuple[RuntimeSnapshot, RuntimeSnapshot]]:
        """The two most recent snapshots as (earlier, later), or None if fewer than two exist."""
        paths = self.list_snapshots()
        if len(paths) < 2:
            return None
        return self.load(paths[-2]), self.load(paths[-1])
