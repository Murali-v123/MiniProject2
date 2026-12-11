"""Train and Compare Message Phishing Detection Models.

Loads, validates, and preprocesses the message dataset, compares multiple
classifiers (Logistic Regression, Linear SVM, Multinomial NB, Complement NB)
using 5-fold Stratified Cross-Validation and a stratified holdout test set
without data leakage, and saves the best model artifacts + evaluation report.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict

import joblib
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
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
from sklearn.naive_bayes import ComplementNB, MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from detector.message_detector import MessageDetector


def validate_and_load_data(filepath: str) -> pd.DataFrame:
    """Validate schema, handle missing records, and load the dataset."""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Dataset file not found at: {filepath}")

    print(f"[*] Loading dataset from: {filepath}")
    df = pd.read_csv(filepath)

    required_columns = {"text", "label"}
    missing_cols = required_columns - set(df.columns)
    if missing_cols:
        raise ValueError(f"Dataset missing required column(s): {missing_cols}. Found: {list(df.columns)}")

    initial_count = len(df)
    df = df.dropna(subset=["text", "label"]).copy()
    df["label"] = df["label"].astype(int)
    df = df.drop_duplicates(subset=["text"]).reset_index(drop=True)

    print(f"[*] Valid unique records: {len(df)} (dropped {initial_count - len(df)})")
    class_counts = df["label"].value_counts().to_dict()
    print(f"[*] Class distribution: 0 (Legitimate)={class_counts.get(0, 0)}, 1 (Phishing)={class_counts.get(1, 0)}")

    if len(class_counts) < 2:
        raise ValueError("Dataset must contain both classes (0 and 1) to train a classification model.")
    return df


def _build_vectorizer() -> TfidfVectorizer:
    """Create a configured TF-IDF vectorizer."""
    return TfidfVectorizer(
        ngram_range=(1, 2),
        sublinear_tf=True,
        max_features=8000,
        min_df=1,
        stop_words="english",
    )


def train_message_model(
    data_path: str = "data/message_dataset.csv",
    models_dir: str = "models",
    test_size: float = 0.25,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Compare message classifiers, evaluate metrics, and save the best artifacts."""
    os.makedirs(models_dir, exist_ok=True)
    df = validate_and_load_data(data_path)

    X = df["text"].astype(str).apply(MessageDetector.preprocess_text)
    y = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )
    print(f"[*] Stratified split -> Train: {len(X_train)}, Holdout Test: {len(X_test)}")

    candidates = {
        "Logistic Regression": LogisticRegression(
            C=1.5, max_iter=1000, random_state=random_state, class_weight="balanced"
        ),
        "Linear SVM (Calibrated)": CalibratedClassifierCV(
            LinearSVC(C=1.0, random_state=random_state, class_weight="balanced"),
            cv=3,
        ),
        "Multinomial Naive Bayes": MultinomialNB(alpha=0.5),
        "Complement Naive Bayes": ComplementNB(alpha=0.5),
    }

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=random_state)
    comparison_results: Dict[str, Any] = {}
    best_name = None
    best_cv_f1 = -1.0

    print("\n" + "=" * 72)
    print("        MESSAGE MODEL COMPARISON (5-Fold CV + Holdout Test)")
    print("=" * 72)
    print(f"{'Model':<26} {'CV F1':>8} {'Test Acc':>9} {'Prec':>8} {'Recall':>8} {'Test F1':>8}")
    print("-" * 72)

    for name, clf in candidates.items():
        pipe = Pipeline([("tfidf", _build_vectorizer()), ("clf", clf)])
        cv_scores = cross_validate(
            pipe,
            X_train,
            y_train,
            cv=cv,
            scoring=["accuracy", "precision", "recall", "f1"],
            n_jobs=1,
        )
        cv_f1 = float(cv_scores["test_f1"].mean())
        cv_acc = float(cv_scores["test_accuracy"].mean())

        pipe.fit(X_train, y_train)
        y_pred = pipe.predict(X_test)

        acc = float(accuracy_score(y_test, y_pred))
        prec = float(precision_score(y_test, y_pred, zero_division=0))
        rec = float(recall_score(y_test, y_pred, zero_division=0))
        f1 = float(f1_score(y_test, y_pred, zero_division=0))
        cm = confusion_matrix(y_test, y_pred).tolist()

        print(f"{name:<26} {cv_f1:>8.4f} {acc:>9.4f} {prec:>8.4f} {rec:>8.4f} {f1:>8.4f}")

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

    # Fit winning pipeline on X_train for final holdout report and artifact export
    assert best_name is not None
    winning_vec = _build_vectorizer()
    X_train_vec = winning_vec.fit_transform(X_train)
    X_test_vec = winning_vec.transform(X_test)
    winning_clf = candidates[best_name]
    winning_clf.fit(X_train_vec, y_train)
    y_pred_best = winning_clf.predict(X_test_vec)

    print("\n" + "=" * 72)
    print(f"Selected Best Message Model: {best_name} (CV F1 = {best_cv_f1:.4f})")
    print("Holdout Classification Report:")
    print(classification_report(y_test, y_pred_best, target_names=["Legitimate (0)", "Phishing (1)"]))

    model_output = os.path.join(models_dir, "message_model.pkl")
    vect_output = os.path.join(models_dir, "message_vectorizer.pkl")
    eval_output = os.path.join(models_dir, "message_evaluation.json")

    joblib.dump(winning_clf, model_output)
    joblib.dump(winning_vec, vect_output)

    report_payload = {
        "dataset_path": data_path,
        "total_samples": len(df),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "selected_model": best_name,
        "models": comparison_results,
    }
    with open(eval_output, "w", encoding="utf-8") as f:
        json.dump(report_payload, f, indent=2)

    print(f"[+] Model saved:      {model_output}")
    print(f"[+] Vectorizer saved: {vect_output}")
    print(f"[+] Evaluation saved: {eval_output}")
    return report_payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train and Compare AI Phishing Message Models")
    parser.add_argument("--data", type=str, default="data/message_dataset.csv")
    parser.add_argument("--output_dir", type=str, default="models")
    args = parser.parse_args()

    try:
        train_message_model(data_path=args.data, models_dir=args.output_dir)
    except Exception as err:
        print(f"\n[!] Training failed: {err}", file=sys.stderr)
        sys.exit(1)
