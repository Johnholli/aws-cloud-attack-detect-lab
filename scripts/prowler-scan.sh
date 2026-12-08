#!/usr/bin/env bash
# Run a Prowler CIS AWS Foundations scan and write a redacted score summary.
# Usage: scripts/prowler-scan.sh before|after
set -euo pipefail
label=${1:?usage: $0 before|after}
framework=${PROWLER_FRAMEWORK:-cis_4.0_aws}   # see: prowler aws --list-compliance
here=$(cd "$(dirname "$0")/.." && pwd)
raw="$here/docs/results/raw/$label"          # gitignored: contains your account ID and ARNs
mkdir -p "$raw"

prowler aws --region us-east-1 --compliance "$framework" \
  --output-formats csv html --output-directory "$raw" --output-filename "prowler-$label" || true
# Prowler exits non-zero when checks fail. That is expected for the "before" scan.

python3 - "$raw" "$label" "$framework" "$here/docs/results/prowler-$label.md" <<'PY'
import csv, glob, re, sys, collections
raw, label, framework, out = sys.argv[1:]
files = [f for f in glob.glob(f"{raw}/*.csv") if "compliance" not in f]
rows = []
for f in files:
    with open(f, newline="") as fh:
        sample = fh.read(4096); fh.seek(0)
        rows += list(csv.DictReader(fh, dialect=csv.Sniffer().sniff(sample, delimiters=";,")))
status = collections.Counter(r.get("STATUS") or r.get("status") for r in rows)
p, f = status.get("PASS", 0), status.get("FAIL", 0)
score = 100 * p / (p + f) if p + f else 0
fails = collections.Counter()
for r in rows:
    if (r.get("STATUS") or r.get("status")) == "FAIL":
        fails[(r.get("SEVERITY") or r.get("severity") or "?", r.get("CHECK_ID") or r.get("check_id") or "?")] += 1
acct = re.compile(r"\b\d{12}\b")
with open(out, "w") as o:
    o.write(f"# Prowler {framework} scan: {label}\n\n")
    o.write(f"**Pass rate: {score:.1f}%** ({p} pass, {f} fail)\n\n")
    o.write("| Severity | Failing check | Resources |\n|---|---|---|\n")
    for (sev, check), n in sorted(fails.items(), key=lambda x: (x[0][0] != "critical", x[0][0] != "high", -x[1])):
        o.write(f"| {sev} | `{acct.sub('<acct>', check)}` | {n} |\n")
print(f"{label}: {score:.1f}% pass ({p} pass / {f} fail) -> {out}")
PY
echo "Full HTML report (do not commit unredacted): $raw"
