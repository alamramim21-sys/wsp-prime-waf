"""ML bot model — logistic (bundled) or optional XGBoost artifact."""
from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class MLBotResult:
    score: int = 0  # 0-100
    available: bool = False
    model_type: str = ""


_state: dict[str, Any] = {"ready": False}


def load_model(path: str | None = None) -> bool:
    global _state
    base = Path("waf/models")
    # Prefer XGBoost if present
    xgb_path = Path(path) if path else base / "bot_xgb.json"
    if xgb_path.is_file():
        try:
            import xgboost as xgb
            booster = xgb.Booster()
            booster.load_model(str(xgb_path))
            _state = {
                "ready": True,
                "type": "xgboost",
                "model": booster,
                "features": ["bot_score", "header_count", "path_len", "is_dc", "anomaly", "ua_len"],
            }
            return True
        except Exception:
            pass
    # Logistic fallback (always ship bot_model.json)
    logistic_path = base / "bot_model.json"
    if logistic_path.is_file():
        data = json.loads(logistic_path.read_text(encoding="utf-8"))
        _state = {
            "ready": True,
            "type": "logistic",
            "weights": data["weights"],
            "bias": data["bias"],
            "means": data["means"],
            "stds": data["stds"],
            "features": data["features"],
        }
        return True
    _state = {"ready": False}
    return False


def predict(features: dict[str, Any]) -> MLBotResult:
    if not _state.get("ready"):
        # try lazy load
        if not load_model():
            return MLBotResult(available=False)
    feats = _state["features"]
    row = [float(features.get(k, 0)) for k in feats]
    if _state["type"] == "xgboost":
        try:
            import xgboost as xgb
            dm = xgb.DMatrix([row], feature_names=feats)
            prob = float(_state["model"].predict(dm)[0])
            return MLBotResult(score=int(max(0, min(100, prob * 100))), available=True, model_type="xgboost")
        except Exception:
            return MLBotResult(available=False)
    # logistic
    means, stds, w, b = _state["means"], _state["stds"], _state["weights"], _state["bias"]
    normed = [(row[i] - means[i]) / (stds[i] or 1.0) for i in range(len(row))]
    z = b + sum(wi * xi for wi, xi in zip(w, normed))
    z = max(-20.0, min(20.0, z))
    prob = 1.0 / (1.0 + math.exp(-z))
    return MLBotResult(score=int(max(0, min(100, prob * 100))), available=True, model_type="logistic")
