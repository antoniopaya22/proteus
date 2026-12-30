<p align="center">
  <img src="website/assets/logo.svg" width="72" alt="Proteus logo">
</p>

<h1 align="center">Proteus</h1>

<p align="center">
  <b>Monotone network intrusion detection on conserved traffic evidence, with certified alerts</b>
</p>

<p align="center">
  <a href="https://github.com/antoniopaya22/proteus/actions/workflows/ci.yml"><img src="https://github.com/antoniopaya22/proteus/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://antoniopaya22.github.io/proteus/"><img src="https://img.shields.io/badge/docs-online-244ded" alt="Documentation"></a>
  <img src="https://img.shields.io/badge/python-3.11%20|%203.12-244ded?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/paper-submitted-f5a524" alt="Paper">
  <a href="https://doi.org/10.5281/zenodo.25008938"><img src="https://img.shields.io/badge/Zenodo-10.5281%2Fzenodo.25008938-1682D4" alt="Zenodo"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-244ded" alt="License"></a>
</p>

<p align="center">
  <a href="https://antoniopaya22.github.io/proteus/">Documentation</a> ·
  <a href="https://antoniopaya22.github.io/proteus/getting-started/quickstart/">Quickstart</a> ·
  <a href="https://antoniopaya22.github.io/proteus/concepts/">Concepts</a> ·
  <a href="https://antoniopaya22.github.io/proteus/guide/reproduce/">Reproduce</a> ·
  <a href="README.es.md">Español</a>
</p>

<p align="center">
  <a href="https://antoniopaya22.github.io/proteus/"><img src="website/assets/screenshot-home.png" alt="Proteus website: intrusion alerts certified against additive manipulation of network traffic" width="860"></a>
</p>

---

Successor of [Apollon](https://doi.org/10.1016/j.cose.2023.103546): network intrusion
detection that is robust to adversarial evasion. Instead of hiding which model answers,
Proteus detects on **conserved evidence**: per-entity counters that the attacker's free
operations (padding, inserted packets, split connections, decoys, new source ports) can
only increase. A **monotone core** scores that evidence, so additive manipulation cannot lower its
score, and an alert that survives a slack set by the flow exporter is **certified**,
under stated assumptions about the exporter, against any combination of those
operations with a single extra model evaluation. The certificate is narrow (in the
paper it covers alerts in 10 of 24 volumetric campaigns and scans at the alarm budget,
and none on the captures with real backgrounds); what is left to the attacker, going slower, from more sources or with
smaller requests, is measured as the **harm frontier**.

The paper has been submitted for publication. Full documentation, in English and Spanish, at
**https://antoniopaya22.github.io/proteus/**.

## Installation

Python ≥ 3.11 (the experiments used 3.12.3).

```sh
uv sync --frozen --extra dev --extra attacks --extra packets   # exact versions of the paper (uv.lock)
uv run pytest                                     # about 290 tests, five minutes
```

Without the lockfile: `uv venv && uv pip install -e ".[dev,attacks,packets]"` (ART is only needed for
the attacks on the per-flow shell, dpkt and NFStream for packet captures).

Versions used for the paper: numpy 2.5.4, pandas 3.1.1, scikit-learn 1.9.1, scipy
1.18.1, numba 0.68.1, pyarrow 26.0.1, adversarial-robustness-toolbox 1.20.1, dpkt 1.9.8, nfstream 6.6.0.

## Try it on synthetic evidence

No dataset needed. After installing, run:

```sh
python examples/certificate.py
```

```text
threshold 0.496, alerts on 100.0% of the attack flows
scales 10 s 600 s 3600 s    slack [24.     0.4    0.067]  alerts 100.0%  certified  98.0%
scales 600 s 3600 s         slack [0.4   0.067]  alerts 100.0%  certified  99.3%
```

Output from a clean `python:3.12-slim` container (Python 3.12.16, commit `4b3db53`), in under two seconds; seeds are
fixed. The example trains a monotone core on synthetic per-destination counters, sets a threshold on benign traffic
at a false positive rate of 10⁻³ and checks which alerts survive the slack 2Δ/τ for an exporter timeout Δ = 120 s.

What it shows: how the certificate works and why longer time scales leave a smaller slack.
What it does **not** show: how often alerts are certified on real traffic. The synthetic attacks here are far from
benign traffic, so almost every alert is certified. In the paper the certificate covers alerts in 10 of 24
volumetric campaigns and scans at the alarm budget, and none on the captures with real backgrounds. The guarantee also holds only under
the stated assumptions about the exporter; see [Concepts](https://antoniopaya22.github.io/proteus/concepts/).

## Command line

Every experiment is one command (`proteus <command> --help` for its options):

```sh
proteus --help                                    # list of commands
python examples/certificate.py                    # certify alerts on synthetic evidence
proteus prepare --dataset cicids2017 --raw data/raw/cicids2017 --out data/processed/cicids2017
PROTEUS_EVIDENCE=v3 proteus detect --train csecicids2018 --test cicids2017 --models proteus proteus_cert
```

## Data

Datasets are not versioned. How to download and convert them is in
[`data/README.md`](data/README.md) and in the
[datasets guide](https://antoniopaya22.github.io/proteus/guide/datasets/).

| Dataset | Use | Source |
|---|---|---|
| Corrected CIC-IDS-2017 and CSE-CIC-IDS-2018 (Liu et al., CNS 2022) | detection across networks, frontiers, attacks | [distrinet](https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/) |
| CIC-IDS-2017 Friday pcap | checking the certificate on packets | CIC (download form) |
| CTU-13 | real traffic with an unlabelled background | Stratosphere Lab (CTU) |
| UGR'16 | real ISP traffic with injected attacks | see `data/README.md` |
| CIC-DDoS-2019 | a check of detection on reflection and SYN floods | see `data/README.md` |

## Reproducing the experiments

`scripts/reproduce.sh` runs every experiment with its exact parameters, stage by stage;
`scripts/paper_tables.sh` then regenerates tables and figure data in
`experiments/outputs/paper_tables/`.

```sh
bash scripts/reproduce.sh data        # convert the datasets (once)
bash scripts/reproduce.sh h1 tables   # detection across networks, then tables
bash scripts/reproduce.sh all         # everything, in order
```

Every stage, with what it produces and its memory and time needs, is described in the
[reproduction guide](https://antoniopaya22.github.io/proteus/guide/reproduce/).
Experiments ran on an AWS c6a.4xlarge (16 vCPU, 32 GB RAM, no GPU); runs that evaluate
on CSE-CIC-IDS-2018 reach 16–18 GB, so do not launch two at once on 32 GB.

**Determinism.** Fixed seeds; thresholds are calibrated only on benign traffic of the
test network (other days), without attack labels.

**Environment variables.** `PROTEUS_EVIDENCE` (`v1` by default; `v3` for Proteus and
Proteus-cert), `PROTEUS_TIMER_S` (re-scoring period δ in the certificate slack),
`PROTEUS_PEER` and `PROTEUS_PAIRBASE` (experimental population and pair baselines).

## Layout

| Folder | Content |
|---|---|
| `src/proteus/datasets` | Readers and conversion to Parquet (CIC, CTU-13, UNSW-NB15, UGR'16, CIC-DDoS-2019, CTU-SME-11) |
| `src/proteus/evidence` | Decayed per-entity counters and per-entity baselines |
| `src/proteus/core` | Monotonicity, certificate, calibrated maximum, frontier, explanations, rules, poisoning |
| `src/proteus/packets` | pcap reading, flow exporter and free operations on packets |
| `src/proteus/shell` | Per-flow shell |
| `src/proteus/attacks` | Attacker operations on flow records |
| `src/proteus/baselines` | Apollon, rate rules, KitNET, randomised smoothing |
| `src/proteus/evaluation` | Experiments (`h1`, `frontier_exp`, `adaptive`, `poisoning`, `packet_check`, …) and tables |
| `tests/` | Tests, including the properties the guarantee rests on |
| `examples/` | Runnable examples (no dataset needed) |
| `scripts/` | `reproduce.sh` and `paper_tables.sh` |
| `website/` | Documentation website (MkDocs Material, English and Spanish) |
| `docs/` | Research notes (Spanish): related work, design, plan and results log |
| `experiments/outputs/` | Results (CSV/JSON), not versioned |

## Citation

> A. Payá González, S. Arroni del Riego. Proteus: Monotone Network Intrusion Detection
> with Alerts Certified against Additive Traffic Manipulation. Manuscript submitted for
> publication, 2026.

To cite the software itself, use its Zenodo DOI, which always points to the latest archived
version: [10.5281/zenodo.25008938](https://doi.org/10.5281/zenodo.25008938).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache License 2.0](LICENSE).
