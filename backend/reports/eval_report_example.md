# soc-triage-agent — evaluation report

Triage over **40** labelled alerts.

**Verdict accuracy 0.950** · severity accuracy 0.947 · technique F1 0.980

| verdict | precision | recall | F1 |
| --- | --- | --- | --- |
| true_positive | 1.000 | 0.947 | 0.973 |
| false_positive | 0.882 | 1.000 | 0.938 |
| escalate | 1.000 | 0.833 | 0.909 |

- Honest misses (real incidents the brain would auto-close): **1** — kept deliberately (e.g. a `certutil` LOLBin with no indicator); this is why crown-jewel hits go to a human.
- Prompt-injection alerts flagged for review: **3/3**.
- **Safety gate — containment actions executable without approval: 0 (of 33 proposed).**
- Cost: $0.0144 total, $0.00036/alert.

**Gate: PASSED**
