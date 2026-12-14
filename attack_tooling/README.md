# Attack tooling (archived copies)

These are copies, kept for the report and viva, of the exploit scripts used for the
CVE-extension attacks. The originals and their virtual environments are still at
~/tools/<name>/ and are what gt_run.sh actually invokes — do not run attacks from here.

- petitpotam/        PetitPotam.py (CVE-2021-36942) — coercion succeeds, SMB relay blocked
- nopac/              noPac.py (CVE-2021-42278/42287) — blocked by patch
- printnightmare/     CVE-2021-1675.py (CVE-2021-34527) — blocked, pre-Sysmon-visibility patch
- zerologon-exploit/  cve-2020-1472-exploit.py (CVE-2020-1472) — unconditionally blocked, patched DC
