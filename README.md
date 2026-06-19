# DH-PSI Collaborative Playlist Matching

This directory contains the isolated implementation and experimental artifacts for the technical report **Diffie-Hellman Based Private Set Intersection for Collaborative Playlist Matching Without Revealing Full Listening History**.

The prototype compares clear-text matching, deterministic SHA-256 matching, and a commutative finite-field Diffie-Hellman PSI construction. It is an educational honest-but-curious prototype, not a malicious-secure production protocol.

## Reproduce

From this directory:

```powershell
python -m pytest -q
python run_experiments.py
python plot_results.py
```

`run_experiments.py` uses the fixed seed recorded in the CSV files. A full run evaluates playlist sizes 50, 100, 500, and 1,000, overlap ratios 5%, 10%, 25%, and 50%, five measured repetitions, and RFC 3526 groups 14 and 15.

## Security scope

The encrypted transcript hides raw non-intersection identifiers from a passive observer under the discrete-log/DDH assumptions of the selected group. Set sizes, message sizes, and the final intersection remain visible. A protocol participant can also test deliberately submitted guesses, so the implementation does not claim malicious security.

