"""Evaluation metrics, computed per alert (positive class = TP alert = real vulnerability)."""
import numpy as np
from sklearn.metrics import average_precision_score, matthews_corrcoef


def confusion(y_true, y_pred):
    y_true, y_pred = np.asarray(y_true), np.asarray(y_pred)
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    return tp, fp, tn, fn


def evaluate(y_true, y_pred, y_score=None):
    tp, fp, tn, fn = confusion(y_true, y_pred)
    div = lambda a, b: a / b if b else 0.0
    recall, precision = div(tp, tp + fn), div(tp, tp + fp)
    out = {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "recall": recall,
        "precision": precision,
        "f1": div(2 * precision * recall, precision + recall),
        "fpr": div(fp, fp + tn),
        # MCC is 0 by definition when one confusion row/column is empty (e.g. B1)
        "mcc": float(matthews_corrcoef(y_true, y_pred)) if len(set(y_pred)) > 1 else 0.0,
    }
    if y_score is not None and len(set(y_true)) > 1:
        out["pr_auc"] = float(average_precision_score(y_true, y_score))
    return out


def relative_fpr_reduction(fpr_model, fpr_b1=1.0):
    return (fpr_b1 - fpr_model) / fpr_b1 if fpr_b1 else 0.0
