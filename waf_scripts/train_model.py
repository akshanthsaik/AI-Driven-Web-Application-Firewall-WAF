"""Train the Random Forest WAF model on features produced by data_loader.py."""

import argparse
import json
import logging
import sys

import joblib
import matplotlib

matplotlib.use("Agg")  # headless: we only save figures to disk
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import shap
from imblearn.over_sampling import SMOTE
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from skopt import BayesSearchCV
from skopt.space import Categorical, Integer

from waf_scripts.config import FEATURES_FILE, LABELS_FILE, MODEL_DIR, MODEL_PATH
from waf_scripts.features import FEATURE_NAMES

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

RANDOM_STATE = 42
FEATURE_IMPORTANCE_PLOT = MODEL_DIR / "feature_importance.png"
PRECISION_RECALL_PLOT = MODEL_DIR / "precision_recall_curve.png"
METRICS_FILE = MODEL_DIR / "metrics.json"


def load_data():
    if not FEATURES_FILE.exists():
        raise FileNotFoundError(f"{FEATURES_FILE} missing - run `python -m waf_scripts.data_loader` first")
    X = pd.read_csv(FEATURES_FILE)
    y = pd.read_csv(LABELS_FILE)["label"]

    if list(X.columns) != FEATURE_NAMES:
        raise ValueError("Processed features are stale - re-run `python -m waf_scripts.data_loader`")
    if len(X) != len(y):
        raise ValueError("Feature/label count mismatch")
    if X.isnull().any().any():
        raise ValueError("NaN values in features")

    logger.info(f"Loaded {len(X)} samples with {X.shape[1]} features")
    logger.info(f"Class distribution: {y.value_counts().to_dict()}")
    return X, y


def handle_imbalance(X_train, y_train):
    """Oversample the TRAINING split only, so the test set has no synthetic rows."""
    counts = y_train.value_counts()
    if counts.min() / counts.max() < 0.3:
        logger.info("Applying SMOTE to the training split")
        return SMOTE(random_state=RANDOM_STATE).fit_resample(X_train, y_train)
    logger.info("Class balance acceptable, skipping SMOTE")
    return X_train, y_train


def train_model(X_train, y_train, n_iter):
    search = BayesSearchCV(
        estimator=RandomForestClassifier(
            class_weight="balanced", random_state=RANDOM_STATE, n_jobs=-1
        ),
        search_spaces={
            "n_estimators": Integer(100, 500),
            "max_depth": Categorical([10, 20, 30, None]),
            "min_samples_split": Integer(2, 10),
            "min_samples_leaf": Integer(1, 4),
            "max_features": Categorical(["sqrt", "log2"]),
        },
        n_iter=n_iter,
        scoring="roc_auc",
        cv=StratifiedKFold(n_splits=3, shuffle=True, random_state=RANDOM_STATE),
        random_state=RANDOM_STATE,
        verbose=0,
    )
    logger.info(f"Starting Bayesian hyperparameter search ({n_iter} iterations)...")
    search.fit(X_train, y_train)
    logger.info(f"Best params: {dict(search.best_params_)}")
    logger.info(f"Best CV ROC-AUC: {search.best_score_:.4f}")
    return search.best_estimator_


def evaluate_model(model, X_test, y_test):
    y_proba = model.predict_proba(X_test)[:, 1]
    y_pred = (y_proba >= 0.5).astype(int)

    metrics = {
        "accuracy": accuracy_score(y_test, y_pred),
        "roc_auc": roc_auc_score(y_test, y_proba),
        "f1": f1_score(y_test, y_pred),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
    }
    logger.info("\n" + classification_report(y_test, y_pred, target_names=["normal", "attack"]))

    precision, recall, _ = precision_recall_curve(y_test, y_proba)
    plt.figure()
    plt.plot(recall, precision)
    plt.xlabel("Recall")
    plt.ylabel("Precision")
    plt.title("Precision-Recall Curve")
    plt.savefig(PRECISION_RECALL_PLOT, bbox_inches="tight")
    plt.close()
    return metrics


def explain_model(model, X_test, sample_size=1000):
    try:
        sample = X_test.sample(min(sample_size, len(X_test)), random_state=RANDOM_STATE)
        shap_values = shap.TreeExplainer(model).shap_values(sample)
        # Older shap returns [class0, class1]; newer returns (n_samples, n_features, n_classes).
        attack_values = shap_values[1] if isinstance(shap_values, list) else np.asarray(shap_values)[..., 1]
        plt.figure()
        shap.summary_plot(attack_values, sample, show=False)
        plt.savefig(FEATURE_IMPORTANCE_PLOT, bbox_inches="tight")
        plt.close()
        logger.info(f"SHAP summary saved to {FEATURE_IMPORTANCE_PLOT}")
    except Exception as e:  # explainability is nice-to-have, never fatal
        logger.warning(f"SHAP explanation failed: {e}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--n-iter", type=int, default=30, help="Bayesian search iterations")
    args = parser.parse_args(argv)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    X, y = load_data()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=RANDOM_STATE
    )
    X_train, y_train = handle_imbalance(X_train, y_train)

    model = train_model(X_train, y_train, args.n_iter)
    metrics = evaluate_model(model, X_test, y_test)
    logger.info(
        f"Test accuracy {metrics['accuracy']:.4f} | ROC-AUC {metrics['roc_auc']:.4f} | F1 {metrics['f1']:.4f}"
    )

    explain_model(model, X_test)
    joblib.dump(model, MODEL_PATH)
    METRICS_FILE.write_text(json.dumps(metrics, indent=2))
    logger.info(f"Model saved to {MODEL_PATH}")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        logger.error(f"Training failed: {e}")
        sys.exit(1)
