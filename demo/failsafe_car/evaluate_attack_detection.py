"""Evaluate a synthetic, held-out attack-screening experiment.

This script is separate from the OTA executable and does not use physical
vehicle or CAN data. It compares Isolation Forest with a simple robust
median/MAD baseline on a chronological hold-out from the synthetic CSV.
"""

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score


DATA_PATH = Path(__file__).parent / "data" / "vehicle_telemetry.csv"
OUTPUT_PATH = Path(__file__).parent / "data" / "attack_detection_evaluation.csv"
FEATURES = ["speed_kmh", "rpm", "throttle_pos", "brake_pressure"]
SEED = 42


def robust_baseline(train: np.ndarray, samples: np.ndarray) -> np.ndarray:
    """Flag rows outside a per-feature 3.5 scaled-MAD envelope."""
    median = np.median(train, axis=0)
    mad = np.median(np.abs(train - median), axis=0)
    scale = 1.4826 * mad
    std = np.std(train, axis=0)
    scale = np.where(scale > 0, scale, np.where(std > 0, std, 1.0))
    return (np.abs((samples - median) / scale) > 3.5).any(axis=1)


def scenario_samples(clean: pd.DataFrame) -> dict[str, pd.DataFrame]:
    """Create explicit synthetic attack variants from held-out records."""
    replay = clean.copy()
    # Replay an older complete telemetry segment. Marginal-value models are
    # not expected to identify chronology when no sequence feature is used.
    replay.loc[:, FEATURES] = np.roll(clean[FEATURES].to_numpy(), 100, axis=0)

    spoofing = clean.copy()
    spoofing.loc[:, "speed_kmh"] = 55.0

    fdia = clean.copy()
    fdia.loc[:, "speed_kmh"] = fdia["speed_kmh"] * 0.65 + 5.0

    return {"replay": replay, "spoofing": spoofing, "fdia": fdia}


def report_metrics(model_name: str, scenario: str,
                   y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, object]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "model": model_name,
        "scenario": scenario,
        "test_normal": int((y_true == 0).sum()),
        "test_attack": int((y_true == 1).sum()),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else 0.0,
    }


def main() -> None:
    df = pd.read_csv(DATA_PATH, parse_dates=["timestamp"])
    if not set(FEATURES + ["is_anomaly", "timestamp"]).issubset(df.columns):
        raise ValueError("Telemetry CSV does not contain the expected columns.")

    normal = df.loc[df["is_anomaly"] == 0].sort_values("timestamp").reset_index(drop=True)
    if len(normal) < 10:
        raise ValueError("At least ten normal synthetic records are required.")

    split = int(len(normal) * 0.8)
    train = normal.iloc[:split][FEATURES].to_numpy(dtype=float)
    held_out = normal.iloc[split:][FEATURES].reset_index(drop=True)
    if len(train) == 0 or len(held_out) == 0:
        raise ValueError("Chronological train/test split produced an empty partition.")

    isolation_forest = IsolationForest(contamination=0.01, random_state=SEED)
    isolation_forest.fit(train)

    results: list[dict[str, object]] = []
    for scenario_name, attacked in scenario_samples(held_out).items():
        x_test = np.concatenate(
            [held_out.to_numpy(dtype=float), attacked[FEATURES].to_numpy(dtype=float)],
            axis=0,
        )
        y_true = np.concatenate(
            [np.zeros(len(held_out), dtype=int), np.ones(len(attacked), dtype=int)]
        )

        isolation_predictions = (isolation_forest.predict(x_test) == -1).astype(int)
        baseline_predictions = robust_baseline(train, x_test).astype(int)
        results.append(report_metrics("Isolation Forest", scenario_name,
                                      y_true, isolation_predictions))
        results.append(report_metrics("3.5-MAD baseline", scenario_name,
                                      y_true, baseline_predictions))

    result_df = pd.DataFrame(results)
    result_df.to_csv(OUTPUT_PATH, index=False)
    print(f"Synthetic records: {len(df)}; normal train: {len(train)}; "
          f"held-out normal: {len(held_out)}; generated attacks per scenario: {len(held_out)}")
    print(result_df.to_string(index=False, float_format=lambda value: f"{value:.3f}"))
    print(f"Saved: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
