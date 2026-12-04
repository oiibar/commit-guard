from __future__ import annotations

import numpy as np
from sklearn.metrics import average_precision_score, confusion_matrix, matthews_corrcoef


def evaluate(y_true, y_pred, y_score=None) -> dict:
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel())
    rec = tp / (tp + fn) if tp + fn else 0.0
    pre = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * pre * rec / (pre + rec) if pre + rec else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    mcc = float(matthews_corrcoef(y_true, y_pred)) if len(set(y_pred)) > 1 else 0.0
    pr_auc = float(average_precision_score(y_true, y_score)) if y_score is not None else None
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, recall=rec, precision=pre, f1=f1, fpr=fpr, mcc=mcc, pr_auc=pr_auc)


def success_check(m_model: dict, m_b1: dict) -> dict:
    fpr_red = round((m_b1["fpr"] - m_model["fpr"]) / m_b1["fpr"], 9)
    rec_drop_pp = round((m_b1["recall"] - m_model["recall"]) * 100, 9)
    return dict(fpr_reduction=fpr_red, recall_drop_pp=rec_drop_pp, passed=bool(fpr_red >= 0.30 and rec_drop_pp <= 5.0))


def pick_threshold(y_val, s_val, min_recall: float) -> float:
    """Step 7.5: the largest threshold that keeps at least min_recall of the val TPs."""
    pos = np.sort(np.asarray(s_val)[np.asarray(y_val) == 1])
    return float(pos[int(np.floor((1 - min_recall) * len(pos)))])
