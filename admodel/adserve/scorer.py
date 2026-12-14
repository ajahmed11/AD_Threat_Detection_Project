"""Loading a serving bundle (state_dict + vocab + meta) and scoring a single windows.

Scoring is identical to admodel.evaluate.window_scores for the RNN models.
masking each and every position at once, taking the surprisal (-log p) of the true key, window score = max surprisal.

For LogBERT only the masked-surprisal term is used at serve time (no hypersphere term).
"""

from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path

import numpy as np
import torch

from admodel import models, data as D

ARCH_REGISTRY = ("lstm", "bilstm", "logbert")   # fixed allow-list; nothing is unpickled


class Scorer:

    def __init__(self, bundle_dir: str | Path):
        b = Path(bundle_dir)
        self.meta = json.loads((b / "meta.json").read_text())
        self.vocab = json.loads((b / "vocab.json").read_text())
        arch = self.meta["arch"]

        if arch not in ARCH_REGISTRY:
            raise ValueError(f"unknown arch {arch!r}")
        expected = os.environ.get("ADSERVE_MODEL_SHA256")
        digest = hashlib.sha256((b / "model.pt").read_bytes()).hexdigest()

        if expected and digest != expected.lower():
            raise SystemExit(f"model.pt hash mismatch: {digest} != {expected}")
        self.arch = arch
        self.sha256 = digest
        self.threshold = float(self.meta["threshold"])
        self.window = int(self.meta["window_size"])
        self.mask_id = int(self.meta["mask_id"])
        self.model = models.build(arch, int(self.meta["vocab_size"]))
        sd = torch.load(b / "model.pt", map_location="cpu", weights_only=True)
        self.model.load_state_dict(sd)
        self.model.eval()
        torch.set_num_threads(max(1, int(os.environ.get("ADSERVE_THREADS", "2"))))

    @torch.no_grad()

    def score(self, window_ids: list[int]) -> tuple[float, int]:

        """Return (window score, index of most surprising position)."""

        w = torch.as_tensor(window_ids, dtype=torch.long)
        inp, true = D.eval_mask_each_position(w, self.mask_id)   # (W, W), (W,)
        out = self.model(inp)
        logits = out[0] if isinstance(out, tuple) else out
        rows = torch.arange(inp.size(0))
        logp = torch.log_softmax(logits[rows, rows % self.window], dim=-1)
        surpr = -logp[rows, true]
        i = int(torch.argmax(surpr))

        return float(surpr[i]), i
