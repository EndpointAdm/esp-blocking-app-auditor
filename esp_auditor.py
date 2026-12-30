#!/usr/bin/env python3
"""Offline ESP blocking-app risk auditor. No tenant calls.

Reads a CSV of candidate blocking apps and scores stall risk so the
blocking set stays small, fast, and provable in a pilot ring.
"""
import argparse, csv, sys
from pathlib import Path

def score_app(row, names):
    score, reasons = 0, []
    typ = (row.get("type") or "").strip().lower()
    size = float(row.get("size_mb") or 0)
    deps = [d.strip() for d in (row.get("dependencies") or "").split(";") if d.strip()]
    reboot = (row.get("reboot") or "").strip().lower() in ("yes", "true", "1", "required")
    detection = (row.get("detection") or "").strip().lower()
    if typ in ("lob msi", "msi", "lob"):
        score += 30; reasons.append("LOB MSI in blocking set: mixing LOB MSI with Win32 can stall ESP")
    if size >= 1000: score += 30; reasons.append(f"very large ({size:.0f} MB) blocks desktop for every user")
    elif size >= 300: score += 15; reasons.append(f"large ({size:.0f} MB)")
    if reboot: score += 25; reasons.append("reboot during ESP risks stall/loop")
    for d in deps:
        if d not in names:
            score += 20; reasons.append(f"dependency '{d}' not in app list")
    if len(deps) >= 3: score += 10; reasons.append("deep dependency chain")
    if detection in ("", "none", "unknown"):
        score += 25; reasons.append("detection unknown — false negative stalls ESP")
    elif detection == "script":
        score += 10; reasons.append("script detection: verify exit/stdout/stderr contract")
    return min(score, 100), reasons

def audit(rows):
    names = {(r.get("name") or "").strip() for r in rows}
    out = []
    for r in rows:
        s, reasons = score_app(r, names)
        verdict = "GO" if s < 30 else ("REVIEW" if s < 60 else "NO-GO as blocking")
        out.append({**r, "risk_score": s, "verdict": verdict, "reasons": "; ".join(reasons) or "low risk"})
    blocking = [r for r in out if (r.get("blocking") or "yes").strip().lower() in ("yes", "true", "1")]
    types = {(r.get("type") or "").lower() for r in blocking}
    overall = "GO"
    if any(r["verdict"].startswith("NO-GO") for r in blocking): overall = "NO-GO"
    elif len(blocking) > 5 or any(r["verdict"] == "REVIEW" for r in blocking): overall = "REVIEW"
    notes = []
    if len(blocking) > 5: notes.append(f"{len(blocking)} blocking apps — keep the set minimal; move the rest post-desktop")
    if any("msi" in t for t in types) and any("win32" in t for t in types):
        notes.append("LOB MSI + Win32 mixed in blocking set — known ESP stall pattern; pilot proof required")
    return out, overall, notes

def main(argv=None):
    p = argparse.ArgumentParser(description="Offline ESP blocking-app auditor.")
    p.add_argument("csv_in"); p.add_argument("--csv", default="esp-audit.csv"); p.add_argument("--md", default="esp-audit.md")
    a = p.parse_args(argv)
    try:
        with open(a.csv_in, newline="", encoding="utf-8-sig") as fh: rows = list(csv.DictReader(fh))
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr); return 2
    out, overall, notes = audit(rows)
    fields = list(rows[0].keys()) + ["risk_score", "verdict", "reasons"] if rows else ["name", "risk_score", "verdict", "reasons"]
    with open(a.csv, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore"); w.writeheader(); w.writerows(out)
    lines = ["# ESP blocking-app audit (offline)", "", f"**Overall: {overall}**", ""]
    lines += [f"- {n}" for n in notes] + ["", "| App | Type | Size MB | Risk | Verdict | Reasons |", "|---|---|---|---|---|---|"]
    for r in out:
        lines.append(f"| {r.get('name','')} | {r.get('type','')} | {r.get('size_mb','')} | {r['risk_score']} | {r['verdict']} | {r['reasons']} |")
    lines += ["", "Pilot proof: wipe-to-ready, zero touches, two consecutive builds before fleet rollout."]
    Path(a.md).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Overall {overall}: {len(out)} apps -> {a.csv}, {a.md}")
    return 0 if overall == "GO" else 1

if __name__ == "__main__":
    raise SystemExit(main())
