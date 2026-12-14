# Attribution

Everything under `attack_tooling/` is **third-party security research
tooling**, used in this project's isolated lab only to generate labelled
attack traffic against the project's own Active Directory environment. None
of it was authored by the project author, and it is kept here only so the
lab's attack scenarios are reproducible; each tool keeps its own README and
original license where one was provided.

| Folder | Tool | Technique | Original author / source |
| --- | --- | --- | --- |
| `nopac/` | noPac.py | CVE-2021-42278 / CVE-2021-42287 (noPac) | Original public PoC author (see `nopac/README.md`) |
| `petitpotam/` | PetitPotam | CVE-2021-36942 (coerced authentication via EFSRPC/LSARPC) | Original public PoC author (see `petitpotam/README.md`) |
| `printnightmare/` | SharpPrintNightmare | CVE-2021-1675 / CVE-2021-34527 (PrintNightmare) | Original public PoC author (see `printnightmare/README.md`) |
| `zerologon-exploit/` | Zerologon exploit/relay scripts | CVE-2020-1472 (Zerologon) | Original public PoC author (see `zerologon-exploit/README.md`) |

These tools are included for academic, defensive-research purposes only (to
validate the project's Wazuh detection rules and ML anomaly detectors
against real exploit traffic in an isolated lab). They are not intended for
use against systems the user does not own or have explicit authorization to
test.
