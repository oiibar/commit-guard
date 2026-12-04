# GPU runbook: CodeBERT (Phase 7)

`train_codebert.py` runs unchanged on any CUDA box from one folder. This runbook uses a Kaggle notebook with one
T4. Colab or a university GPU works the same way: copy the folder, install two packages, run the commands.

## 1. Build the upload folder (local, from the repo root)

```bash
cd src/ml
rm -rf /tmp/cg_upload && mkdir -p /tmp/cg_upload/ml/{configs,models,data/processed,data/interim}
cp utils.py /tmp/cg_upload/ml/
cp configs/main.yaml /tmp/cg_upload/ml/configs/
cp models/train_codebert.py /tmp/cg_upload/ml/models/
cp data/processed/inputs_V{0,1,2,3}.parquet /tmp/cg_upload/ml/data/processed/
cp data/interim/alerts_labeled.parquet /tmp/cg_upload/ml/data/interim/
cd /tmp/cg_upload && python -m zipfile -c cg_ml.zip ml
```

About 21 MB. Re-upload `configs/main.yaml` after the settings are frozen (between batch 1 and batch 2). The frozen settings are in its `model` block: max_len 256, lr 3e-5, cw_power 1, 4 epochs, batch size 16.

## 2. Kaggle setup (once per session)

1. In Kaggle, open Datasets, choose New dataset and upload `cg_ml.zip`. Name it `cg-ml`. Kaggle unzips it.
2. New notebook → Settings: Accelerator **GPU T4 x1** (not x2: two GPUs double the effective batch size), Internet **on**.
   Add the `cg-ml` dataset as input.
3. First cell:

```bash
!cp -r /kaggle/input/cg-ml/ml /kaggle/working/ml
!pip install -q "transformers==5.22.1" "accelerate==1.15.0" pyyaml
%cd /kaggle/working/ml
!nvidia-smi --query-gpu=name,memory.total --format=csv
```

4. Put each batch below in one cell and use **Save Version → Save & Run All** so it runs in the background
   (12 h session limit). Keep `CUDA_VISIBLE_DEVICES=0`.

## 3. Jobs

Every command writes `results/scores/{variant}_{tag}_seed{seed}_{val|test}.parquet` and a `_meta.json`.
`--stage run` on V3 also saves the model to `results/models/V3_final_seed{seed}/` (about 500 MB each).
Each run took about 17 minutes on a T4 with fp16 (`wall_s` in the meta file).

### Batch 1: tuning on V3, max_len 256, seed 20 (10 runs, ~2.8 GPU h)

```bash
export CUDA_VISIBLE_DEVICES=0
for lr in 1e-5 2e-5 3e-5 5e-5; do python models/train_codebert.py --variant V3 --stage tune --lr $lr --cw-power 0.5; done
for cw in 0 1; do for lr in 2e-5 3e-5; do python models/train_codebert.py --variant V3 --stage tune --lr $lr --cw-power $cw; done; done
for lr in 2e-5 3e-5; do python models/train_codebert.py --variant V3 --stage tune --lr $lr --cw-power 1.5; done
python models/train_codebert.py --stage select
```

The best point was at cw_power 1, the upper edge of the first grid, so the cw_power 1.5 row was added. The settings
were then frozen in `main.yaml`.

### Batch 2: checks (~0.9 GPU h, frozen settings)

```bash
export CUDA_VISIBLE_DEVICES=0
python models/train_codebert.py --variant V3 --stage run --shuffle-labels --max-len 256
python models/train_codebert.py --variant V3 --stage run --max-len 512
```

The shuffled run must land near the val TP share (0.075). The 512 run is a one-off check; max_len stays 256.

### Batch 3: final seeds and the ablation (15 runs, ~4.4 GPU h)

Seeds 20, 54 and 67 for each variant, all at max_len 256.

```bash
export CUDA_VISIBLE_DEVICES=0
for v in V0 V1 V2 V3 control; do for s in 20 54 67; do python models/train_codebert.py --variant $v --stage run --seed $s; done; done
```

One job: `python models/train_codebert.py --variant control --stage run --seed 54`

Seeds 89 and 44 were not run for CodeBERT (see `seeds_note` in `main.yaml`).

## 4. Download

```bash
!cd /kaggle/working/ml && zip -r /kaggle/working/cg_results.zip results/scores results/codebert_tuning.csv results/models
```

Download `cg_results.zip` from the notebook's Output tab and unzip it into `src/ml/` so the files land in
`src/ml/results/`. Scores and models stay out of git (`src/ml/results/` is ignored).

## 5. What was run

| Batch | Runs | max_len | GPU hours (T4) |
|---|---|---|---|
| 1 tuning (V3, seed 20) | 10 | 256 | 2.8 |
| 2 shuffled V3 and V3 at 512 | 2 | 256 / 512 | 0.9 |
| 3 five variants x seeds 20, 54, 67 | 15 | 256 | 4.4 |
| **Total** | **27** | | **8.0** |

The numbers come from the `wall_s` values and are listed in `docs/06_ml/05_codebert/codebert_report.md`.
