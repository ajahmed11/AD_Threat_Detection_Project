"""Turning a Wazuh archive/alert JSON event into the SAME composite log key used in training
 of (adpipe/src/build_dataset.make_log_key), then converting into a vocabulary id."""

from __future__ import annotations
from typing import Optional

UNK = "<unk>"


def _get(d, path: str):

    cur = d
    for k in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
        if cur is None:
            return None

    return cur


def status_class(s) -> str:

    if s is None:
        return "na"
    s = str(s).lower()

    return "ok" if s in ("0x0", "0") else "fail" if s.startswith("0x") else "other"


class Featurizer:

    def __init__(self, meta: dict, vocab: list[str]):

        f = meta["featurizer"]
        self.key_fields = f["key_fields"]
        self.paths = f["field_paths"]
        self.require = f.get("require_path", "data.win")
        self.host_field = f.get("host_field", "agent.name")
        self.key2id = {k: i for i, k in enumerate(vocab)}
        self.unk = self.key2id[UNK]

    def __call__(self, ev: dict) -> Optional[tuple[str, str, int]]:

        """Returns the (host, logkey, id) or None if the event is not matching the Windows event."""

        if not _get(ev, self.require):
            return None
        
        if _get(ev, self.paths["event_id"]) is None:
            return None
        parts = []
        
        for f in self.key_fields:
        
            if f == "status_class":
                parts.append(status_class(_get(ev, self.paths["status"])))

            else:
                v = _get(ev, self.paths[f])
                parts.append("na" if v is None else str(v))
        key = "|".join(parts)
        host = _get(ev, self.host_field) or "?"
        
        return host, key, self.key2id.get(key, self.unk)
