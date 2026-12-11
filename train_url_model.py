"""Train and Compare URL Phishing Classification Models.

Extracts static lexical and structural URL features using URLDetector,
compares Random Forest, Extra Trees, Gradient Boosting, and Logistic Regression
using 5-fold Stratified Cross-Validation and a holdout test set without data
leakage, and saves the best model + evaluation report.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from detector.url_detector import URLDetector


def validate_and_load_urls(filepath: str) -> pd.DataFrame:
    """Validate schema and clean input URL dataset."""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"URL dataset file not found at: {filepath}")

    print(f"[*] Loading URL dataset from: {filepath}")
    df = pd.read_csv(filepath)

    required_columns = {"url", "label"}
    missing_cols = required_columns - set(df.columns)
    if missing_cols:
        raise ValueError(f"Dataset missing required column(s): {missing_cols}. Found: {list(df.columns)}")

    initial_count = len(df)
    df = df.dropna(subset=["url", "label"]).copy()
    df["label"] = df["label"].astype(int)
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)

    print(f"[*] Valid unique URLs: {len(df)} (dropped {initial_count - len(df)})")
    class_counts = df["label"].value_counts().to_dict()
    print(f"[*] Class distribution: 0 (Legitimate)={class_counts.get(0, 0)}, 1 (Phishing)={class_counts.get(1, 0)}")

    if len(class_counts) < 2:
        raise ValueError("URL dataset must contain both legitimate (0) and phishing (1) examples.")
    return df


def train_url_model(
    data_path: str = "data/url_dataset.csv",
    output_dir: str = "models",
    test_size: float = 0.25,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Extract lexical features, compare URL classifiers, and save the best model."""
    os.makedirs(output_dir, exist_ok=True)
    df = validate_and_load_urls(data_path)

    feature_vectors = []
    labels = []
    for _, row in df.iterrows():
        raw_url = str(row["url"])
        lbl = int(row["label"])
        feats = URLDetector.extract_features(raw_url)
        feature_vectors.append(URLDetector.feature_vector(feats))
        labels.append(lbl)

    X = np.array(feature_vectors)
    y = np.array(labels)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )
    print(f"[*] Stratified split -> Train: {len(X_train)}, Holdout Test: {len(X_test)}")

    candidates = {
        "Random Forest": RandomForestClassifier(
            n_estimators=150, max_depth=12, random_state=random_state, class_weight="balanced"
        ),
        "Extra Trees": ExtraTreesClassifier(
            n_estimators=150, max_depth=12, random_state=random_state, class_weight="balanced"
        ),
        "Gradient Boosting": GradientBoostingClassifier(
            n_estimators=100, max_depth=3, random_state=random_state
        ),
        "Logistic Regression": Pipeline([
            ("scaler", StandardScaler()),
            ("lr", LogisticRegression(C=1.0, max_iter=1000, random_state=random_state, class_weight="balanced")),
        ]),
    }

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=random_state)
    comparison_results: Dict[str, Any] = {}
    best_name = None
    best_cv_f1 = -1.0

    print("\n" + "=" * 72)
    print("          URL MODEL COMPARISON (5-Fold CV + Holdout Test)")
    print("=" * 72)
    print(f"{'Model':<24} {'CV F1':>8} {'Test Acc':>9} {'Prec':>8} {'Recall':>8} {'Test F1':>8}")
    print("-" * 72)

    for name, clf in candidates.items():
        cv_scores = cross_validate(
            clf,
            X_train,
            y_train,
            cv=cv,
            scoring=["accuracy", "precision", "recall", "f1"],
            n_jobs=1,
        )
        cv_f1 = float(cv_scores["test_f1"].mean())
        cv_acc = float(cv_scores["test_accuracy"].mean())

        clf.fit(X_train, y_train)
        y_pred = clf.predict(X_test)

        acc = float(accuracy_score(y_test, y_pred))
        prec = float(precision_score(y_test, y_pred, zero_division=0))
        rec = float(recall_score(y_test, y_pred, zero_division=0))
        f1 = float(f1_score(y_test, y_pred, zero_division=0))
        cm = confusion_matrix(y_test, y_pred).tolist()

        print(f"{name:<24} {cv_f1:>8.4f} {acc:>9.4f} {prec:>8.4f} {rec:>8.4f} {f1:>8.4f}")

        comparison_results[name] = {
            "cv_accuracy": round(cv_acc, 4),
            "cv_f1": round(cv_f1, 4),
            "test_accuracy": round(acc, 4),
            "test_precision": round(prec, 4),
            "test_recall": round(rec, 4),
            "test_f1": round(f1, 4),
            "confusion_matrix": cm,
        }

        if cv_f1 > best_cv_f1:
            best_cv_f1 = cv_f1
            best_name = name

    assert best_name is not None
    winning_clf = candidates[best_name]
    winning_clf.fit(X_train, y_train)
    y_pred_best = winning_clf.predict(X_test)

    print("\n" + "=" * 72)
    print(f"Selected Best URL Model: {best_name} (CV F1 = {best_cv_f1:.4f})")
    print("Holdout Classification Report:")
    print(classification_report(y_test, y_pred_best, target_names=["Legitimate (0)", "Phishing (1)"]))

    top_features = []
    if hasattr(winning_clf, "feature_importances_"):
        importances = winning_clf.feature_importances_
        sorted_idx = np.argsort(importances)[::-1][:8]
        print("Top Influential Lexical Features:")
        for idx in sorted_idx:
            fname = URLDetector.FEATURE_NAMES[idx]
            imp = float(importances[idx])
            print(f"  - {fname:<24}: {imp:.4f}")
            top_features.append({"feature": fname, "importance": round(imp, 4)})

    model_output = os.path.join(output_dir, "url_model.pkl")
    eval_output = os.path.join(output_dir, "url_evaluation.json")

    joblib.dump(winning_clf, model_output)

    report_payload = {
        "dataset_path": data_path,
        "total_samples": len(df),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "selected_model": best_name,
        "top_features": top_features,
        "models": comparison_results,
    }
    with open(eval_output, "w", encoding="utf-8") as f:
        json.dump(report_payload, f, indent=2)

    print(f"[+] URL Model saved:  {model_output}")
    print(f"[+] Evaluation saved: {eval_output}")
    return report_payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train and Compare AI Phishing URL Models")
    parser.add_argument("--data", type=str, default="data/url_dataset.csv")
    parser.add_argument("--output_dir", type=str, default="models")
    args = parser.parse_args()

    try:
        train_url_model(data_path=args.data, output_dir=args.output_dir)
    except Exception as err:
        print(f"\n[!] URL model training failed: {err}", file=sys.stderr)
        sys.exit(1)
