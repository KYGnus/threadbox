#!/usr/bin/env python3
"""
eval_apks.py - measure how trustworthy the APK verdicts are.

Folder layout:
    samples/
        malware/*.apk     known malicious
        benign/*.apk      known clean (e.g. popular apps)

Usage:
    python eval_apks.py samples --mode expert [--no-model] [--csv out.csv]

Prints, for several risk thresholds: TP / FP / FN / TN, precision, recall, F1,
plus ROC AUC (threshold independent). Run it with and without --no-model to see
what the model adds, and tune PERMISSION_RULES / INDICATORS / thresholds in
apk_worker.py based on the false positives and false negatives it lists.
Use at least a few dozen samples per class, otherwise the numbers mean little.
"""

import os
import sys
import csv
import json
import argparse
import subprocess

WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "apk_worker.py")


def run(path, mode, no_model):
    cmd = [sys.executable, WORKER, path, "--mode", mode, "--no-cache"]
    if no_model:
        cmd.append("--no-model")
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        line = [l for l in p.stdout.splitlines() if l.strip()][-1]
        return json.loads(line)
    except Exception as e:
        return {"error": str(e)}


def auc(scores_pos, scores_neg):
    """P(score_pos > score_neg) with ties counted as half."""
    if not scores_pos or not scores_neg:
        return float("nan")
    wins = sum((p > n) + 0.5 * (p == n) for p in scores_pos for n in scores_neg)
    return wins / (len(scores_pos) * len(scores_neg))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--mode", default="expert", choices=("fast", "expert"))
    ap.add_argument("--no-model", action="store_true")
    ap.add_argument("--csv")
    args = ap.parse_args()

    rows = []
    for label, folder in ((1, "malware"), (0, "benign")):
        d = os.path.join(args.root, folder)
        if not os.path.isdir(d):
            sys.exit(f"missing folder: {d}")
        for fn in sorted(os.listdir(d)):
            if fn.lower().endswith(".apk"):
                rep = run(os.path.join(d, fn), args.mode, args.no_model)
                if "error" in rep:
                    print(f"[skip] {fn}: {rep['error']}", file=sys.stderr)
                    continue
                rows.append({
                    "file": fn, "label": label,
                    "risk": rep["risk_score"], "rules": rep["heuristic"]["score"],
                    "model": (rep.get("model") or {}).get("malware_probability"),
                    "verdict": rep["verdict"],
                    "top": "; ".join(rep.get("explanation", [])[:3]),
                })
                print(f"{fn:40s} label={label} risk={rep['risk_score']:5.1f} {rep['verdict']}")

    pos = [r for r in rows if r["label"] == 1]
    neg = [r for r in rows if r["label"] == 0]
    print(f"\nanalyzed: {len(pos)} malware, {len(neg)} benign")
    if not pos or not neg:
        sys.exit("need samples in both classes")

    print(f"\nROC AUC  combined={auc([r['risk'] for r in pos], [r['risk'] for r in neg]):.3f}"
          f"  rules={auc([r['rules'] for r in pos], [r['rules'] for r in neg]):.3f}")
    mp = [r["model"] for r in pos if r["model"] is not None]
    mn = [r["model"] for r in neg if r["model"] is not None]
    if mp and mn:
        print(f"         model={auc(mp, mn):.3f}")

    print(f"\n{'thr':>4} {'TP':>4} {'FP':>4} {'FN':>4} {'TN':>4} {'prec':>6} {'recall':>7} {'F1':>6}")
    for thr in (20, 30, 40, 50, 60, 70, 80):
        tp = sum(r["risk"] >= thr for r in pos)
        fn = len(pos) - tp
        fp = sum(r["risk"] >= thr for r in neg)
        tn = len(neg) - fp
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn)
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        print(f"{thr:>4} {tp:>4} {fp:>4} {fn:>4} {tn:>4} {prec:>6.2f} {rec:>7.2f} {f1:>6.2f}")

    print("\nFalse positives at threshold 40 (benign scored suspicious or worse):")
    for r in sorted((r for r in neg if r["risk"] >= 40), key=lambda r: -r["risk"])[:15]:
        print(f"  {r['file']:36s} {r['risk']:5.1f}  {r['top']}")
    print("\nFalse negatives at threshold 40 (malware scored below suspicious):")
    for r in sorted((r for r in pos if r["risk"] < 40), key=lambda r: r["risk"])[:15]:
        print(f"  {r['file']:36s} {r['risk']:5.1f}  {r['top']}")

    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
        print(f"\nwrote {args.csv}")


if __name__ == "__main__":
    main()
