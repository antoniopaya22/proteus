# Cómo citar Proteus

Proteus se describe en un manuscrito enviado a una revista. El título es provisional y la
referencia se actualizará cuando se publique el manuscrito. Hasta entonces, cítalo así:

> A. Payá González, S. Arroni del Riego. *Proteus: Monotone Network Intrusion Detection with
> Alerts Certified against Additive Traffic Manipulation*. Manuscrito enviado para su
> publicación, 2026.

```bibtex
@unpublished{paya2026proteus,
  title  = {Proteus: Monotone Network Intrusion Detection with Alerts Certified against Additive Traffic Manipulation},
  author = {Pay{\'a} Gonz{\'a}lez, Antonio and Arroni del Riego, Sergio},
  year   = {2026},
  note   = {Manuscript submitted for publication}
}
```

Si usas el código, menciona también el repositorio:
<https://github.com/antoniopaya22/proteus>. Para citar el software, usa su
DOI de Zenodo, que siempre apunta a la última versión archivada:
[10.5281/zenodo.25008938](https://doi.org/10.5281/zenodo.25008938).

## Predecesor: Apollon

Proteus se basa en Apollon, el trabajo anterior de los autores sobre la defensa de los
sistemas de detección de intrusiones basados en aprendizaje automático frente a ataques
adversarios. Si tu trabajo está relacionado con esa línea de investigación, cítalo
también:

> A. Payá, S. Arroni, V. García-Díaz, A. Gómez. Apollon: A robust defense system against
> Adversarial Machine Learning attacks in Intrusion Detection Systems. *Computers &
> Security* 136, 103546, 2024. [doi:10.1016/j.cose.2023.103546](https://doi.org/10.1016/j.cose.2023.103546)

```bibtex
@article{paya2024apollon,
  title   = {Apollon: A robust defense system against Adversarial Machine Learning attacks in Intrusion Detection Systems},
  author  = {Pay{\'a}, Antonio and Arroni, Sergio and Garc{\'i}a-D{\'i}az, Vicente and G{\'o}mez, Alberto},
  journal = {Computers \& Security},
  volume  = {136},
  pages   = {103546},
  year    = {2024},
  doi     = {10.1016/j.cose.2023.103546}
}
```

## Datasets

Los experimentos usan datasets públicos, cada uno con sus propios requisitos de cita.
Cita los datasets que utilices, incluidas las versiones corregidas de CIC-IDS-2017 y
CSE-CIC-IDS-2018 de Liu et al. (CNS 2022). Las fuentes se enumeran en
[Datasets](../guide/datasets.md).
