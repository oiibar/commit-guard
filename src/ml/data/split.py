"""Project-based split: every repository goes to exactly one of train / val / test."""
import numpy as np
import pandas as pd


def project_split(df, ratios=(0.70, 0.15, 0.15), seed=20, group_col="repo_url"):
    """Assign whole projects to splits so that the share of ALERTS is close to `ratios`.

    Projects are shuffled with a fixed seed and filled greedily into train, then val,
    then test. Returns a Series with values 'train' | 'val' | 'test'.
    """
    rng = np.random.default_rng(seed)
    sizes = df.groupby(group_col).size()
    order = np.array(sizes.index, copy=True)  # pandas 3 returns read-only arrays
    rng.shuffle(order)
    total, targets = len(df), np.cumsum(ratios) * len(df)
    assign, running = {}, 0
    for g in order:
        running += sizes[g]
        if running <= targets[0] or not assign:
            assign[g] = "train"
        elif running <= targets[1]:
            assign[g] = "val"
        else:
            assign[g] = "test"
    return df[group_col].map(assign)


def check_no_leak(df, split_col="split", group_col="repo_url"):
    per_group = df.groupby(group_col)[split_col].nunique()
    leaked = per_group[per_group > 1]
    if len(leaked):
        raise AssertionError(f"{len(leaked)} projects appear in more than one split")
    return True
