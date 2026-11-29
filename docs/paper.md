---
layout: doc
title: "Whitepaper"
description: "The Mirage technical whitepaper: threat model, decision path, invariants, implementation, evaluation and related work — with the citation record."
category: project
order: 2
---

The whitepaper is the citable form of Mirage: the threat model, the
decision path (all eleven signals and the verdict ladder with their
published thresholds), the fifteen invariants with their rationale, the
two-port implementation and how golden vectors hold the ports to exact
parity, an honest evaluation including what the evaluation does *not*
show, related work from Berferd to the AI Labyrinth, and the limitations
stated plainly.

**Read it:** [mirage-whitepaper.pdf]({{ site.baseurl }}/assets/paper/mirage-whitepaper.pdf)
(9 pages, 200 KB, vector text)

## What's inside

| § | Section | What it covers |
| --- | --- | --- |
| 1 | Introduction | Why reconnaissance is an opportunity, not only a threat |
| 2 | Threat model | Who is defended against — and the three populations explicitly out of scope |
| 3 | Design | The decision path, the eleven signals, the ladder, the modes, the decoy catalog |
| 4 | Invariants | I1–I15, one line each, and why I1 dominates the rest |
| 5 | Implementation | The Go core and the Worker port, held together by generated canons |
| 6 | Evaluation | Golden vectors, test architecture, live verification — and its honest limits |
| 7 | Related work | Berferd, honeynets, Endlessh, the AI Labyrinth, and the WAF contrast |
| 8 | Limitations | Single-address bans, targeted humans, catalog aging, determinism as a ceiling |
| 9 | Conclusion | The narrow, honest claim |

## Citing Mirage

The repository carries a `CITATION.cff` at its root — GitHub renders a
"Cite this repository" button from it — and the whitepaper is the
citation target. In BibTeX:

```bibtex
{% raw %}@software{mirage2026,
  author  = {{Mirage Shield Project}},
  title   = {Mirage: An Honest Deception Layer for Website
             Reconnaissance Defense},
  year    = {2026},
  url     = {https://github.com/namandhakad712/Mirage},
  version = {0.1.0},
  note    = {Technical whitepaper, v0.1.0}
}{% endraw %}
```

Every claim in the paper is verifiable from the repository: the signal
tables and thresholds are normative in the [SIGNALS
spec]({{ site.baseurl }}/spec/SIGNALS.html), the invariants in
[Invariants]({{ site.baseurl }}/invariants.html), and the arithmetic is
locked by the [golden vectors]({{ site.baseurl }}/spec/golden-vectors/HAND-COMPUTED.html)
— which is precisely what the paper's evaluation section leans on.
