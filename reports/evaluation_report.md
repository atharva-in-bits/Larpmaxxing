# Evaluation report (SIMULATED data)

> All values are computed on labelled datasets produced by this project's software simulator. They are **not** real-world measurements.

## Observation-level results (default seeds)

| Scenario | Obs | TP | FP | TN | FN | Detection rate | FPR | Accuracy | Precision | Recall | F1 | Cells TP/FP/FN | µs/obs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1. Normal legitimate network | 566 | 0 | 1 | 565 | 0 | n/a | 0.2% | 99.8% | 0.0% | n/a | n/a | 0/0/0 | 10.76 |
| 2. Unknown cell identity | 564 | 59 | 0 | 505 | 0 | 100.0% | 0.0% | 100.0% | 100.0% | 100.0% | 1.0 | 1/0/0 | 11.9 |
| 3. Unexpected PLMN | 580 | 55 | 0 | 525 | 0 | 100.0% | 0.0% | 100.0% | 100.0% | 100.0% | 1.0 | 1/0/0 | 10.5 |
| 4. Authentication failure | 587 | 14 | 0 | 508 | 65 | 17.7% | 0.0% | 88.9% | 100.0% | 17.7% | 0.3011 | 1/0/0 | 9.33 |
| 5. Multiple simultaneous anomalies | 572 | 213 | 0 | 359 | 0 | 100.0% | 0.0% | 100.0% | 100.0% | 100.0% | 1.0 | 1/0/0 | 10.19 |
| 6. False-positive test (unusual but valid) | 580 | 0 | 8 | 572 | 0 | n/a | 1.4% | 98.6% | 0.0% | n/a | n/a | 0/1/0 | 9.65 |
| 7. Mixed labelled evaluation set | 1170 | 455 | 1 | 625 | 89 | 83.6% | 0.2% | 92.3% | 99.8% | 83.6% | 0.91 | 5/0/0 | 9.53 |
| **All (pooled)** | 4619 | 796 | 10 | 3659 | 154 | **83.8%** | **0.3%** | **96.5%** | **98.8%** | **83.8%** | 0.9066 | | |

## Cell-level alerts

- **1. Normal legitimate network**: none
- **2. Unknown cell identity**: Suspicious (PLMN 001-01, PCI 630, score 30.0, 8 UEs, sim label rogue)
- **3. Unexpected PLMN**: Suspicious (PLMN 001-99, PCI 956, score 35.0, 9 UEs, sim label rogue)
- **4. Authentication failure**: Suspicious (PLMN 001-01, PCI 250, score 35.0, 13 UEs, sim label rogue)
- **5. Multiple simultaneous anomalies**: High Risk (PLMN 001-01, PCI 357, score 100.0, 22 UEs, sim label rogue)
- **6. False-positive test (unusual but valid)**: Suspicious (PLMN 001-01, PCI 999, score 28.0, 5 UEs, sim label legit)
- **7. Mixed labelled evaluation set**: High Risk (PLMN 001-01, PCI 752, score 100.0, 20 UEs, sim label rogue), High Risk (PLMN 001-01, PCI 25, score 75.0, 28 UEs, sim label rogue), High Risk (PLMN 001-01, PCI 256, score 70.0, 5 UEs, sim label rogue), Suspicious (PLMN 001-01, PCI 865, score 55.0, 9 UEs, sim label rogue), Suspicious (PLMN 001-01, PCI 104, score 35.0, 12 UEs, sim label rogue)

## Robustness over 10 additional seeds (mean ± std)

| Scenario | Detection rate | FPR | Accuracy | Precision |
|---|---:|---:|---:|---:|
| 1. Normal legitimate network | n/a | 0.1% ± 0.2 | 99.9% ± 0.2 | n/a |
| 2. Unknown cell identity | 100.0% ± 0.0 | 0.2% ± 0.5 | 99.8% ± 0.4 | 98.3% ± 4.3 |
| 3. Unexpected PLMN | 100.0% ± 0.0 | 0.1% ± 0.3 | 99.9% ± 0.3 | 98.0% ± 4.3 |
| 4. Authentication failure | 27.3% ± 8.8 | 0.0% ± 0.1 | 88.9% ± 2.3 | 99.6% ± 1.2 |
| 5. Multiple simultaneous anomalies | 100.0% ± 0.0 | 0.3% ± 0.5 | 99.8% ± 0.3 | 99.5% ± 1.0 |
| 6. False-positive test (unusual but valid) | n/a | 0.5% ± 0.5 | 99.5% ± 0.5 | n/a |
| 7. Mixed labelled evaluation set | 88.0% ± 2.9 | 0.1% ± 0.2 | 93.9% ± 1.4 | 99.8% ± 0.2 |
