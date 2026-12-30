# ESP Blocking-App Auditor

Offline ESP blocking-app risk auditor — score blocking apps GO/REVIEW/NO-GO before they stall Autopilot. No tenant.

By EndpointAdm. Offline tool: **no Microsoft tenant, no credentials, no network calls.** Python 3 standard library only.

## What it does

Reads a CSV of candidate Enrollment Status Page blocking apps (name,type,size_mb,dependencies,reboot,detection,blocking) and scores stall risk: LOB MSI mixing, size, reboot, missing/deep dependencies, unknown or script detection. Outputs CSV + Markdown with per-app verdicts and an overall GO / REVIEW / NO-GO.

## Run

```bash
python3 esp_auditor.py examples/apps.csv
```

Exit codes and options: `python3 <tool>.py --help` (see file in this repo).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Honest limitations

Scores are heuristics from the fields you supply; they cannot prove an app installs cleanly. Pilot proof still required: wipe-to-ready, zero touches, two consecutive builds.

Not live-tenant tested. Adapt to your environment, pilot ring first, and verify against current Microsoft Learn guidance before production use.
