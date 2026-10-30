"""B3: gradient-boosted trees on hand-made features (no commit text model).

XGBoost is used when installed; otherwise sklearn's HistGradientBoostingClassifier
(same model family) so the pipeline still runs. The report states which one ran.
"""
import re

import numpy as np
import pandas as pd

SECURITY_WORDS = re.compile(
    r"\b(cve|vuln|secur|inject|xss|csrf|ssrf|overflow|sanitiz|escap|auth|"
    r"bypass|travers|rce|exploit|leak|dos)\w*", re.I)


def make_features(df):
    f = pd.DataFrame(index=df.index)
    sev = df["severity"].fillna("").str.upper()
    f["sev_error"] = (sev == "ERROR").astype(int)
    f["sev_warning"] = (sev == "WARNING").astype(int)
    f["is_test_path"] = df["is_test_path"].astype(int)
    f["span"] = (df["end_line"] - df["start_line"]).clip(lower=0)
    f["start_line"] = df["start_line"]
    f["msg_len"] = df["commit_msg"].fillna("").str.len()
    f["msg_security_words"] = df["commit_msg"].fillna("").map(lambda s: len(SECURITY_WORDS.findall(s)))
    f["alerts_in_file"] = df.groupby("file_change_id")["alert_id"].transform("count")
    f["same_rule_in_file"] = df.groupby(["file_change_id", "rule_id"])["alert_id"].transform("count")
    # rule family (e.g. 'python.lang.security' -> 'security') without leaking rule ids
    # local rule folders prefix the id with the path, so search the parts
    parts = df["rule_id"].fillna("").str.split(".")
    for name in ("security", "correctness", "best-practice", "maintainability", "performance"):
        f[f"fam_{name}"] = parts.map(lambda p: int(name in p))
    return f


def make_model(seed, pos_weight=1.0):
    try:
        from xgboost import XGBClassifier
        return XGBClassifier(n_estimators=300, max_depth=4, learning_rate=0.05,
                             subsample=0.8, colsample_bytree=0.8,
                             scale_pos_weight=pos_weight, random_state=seed,
                             eval_metric="aucpr", n_jobs=4), "xgboost"
    except ImportError:
        from sklearn.ensemble import HistGradientBoostingClassifier
        return HistGradientBoostingClassifier(max_depth=4, learning_rate=0.05,
                                              max_iter=300, class_weight="balanced",
                                              random_state=seed), "sklearn-hgb"


def pick_threshold(y_val, p_val, max_recall_drop=0.05):
    """Highest threshold whose validation recall is >= 1 - max_recall_drop.

    B1 has recall 1.0, so this keeps the drop within 5 percentage points on validation.
    """
    y_val, p_val = np.asarray(y_val), np.asarray(p_val)
    best = 0.0
    for t in np.unique(p_val):
        pred = (p_val >= t).astype(int)
        tp = ((pred == 1) & (y_val == 1)).sum()
        if y_val.sum() and tp / y_val.sum() >= 1 - max_recall_drop:
            best = max(best, float(t))
    return best
