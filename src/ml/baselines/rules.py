"""B1 and B2: the two non-learning baselines."""
import numpy as np


def b1_accept_all(df):
    """B1: every Semgrep alert is shown (predicted TP)."""
    return np.ones(len(df), dtype=int)


def b2_ignore_tests(df):
    """B2: show every alert except those in test / example / docs paths."""
    return (~df["is_test_path"].astype(bool)).astype(int).to_numpy()
