# The 0-100 risk score

## Formula

```
score = min(100,
            cvss_points      # 0-40
          + kev_points       # 0 or 25
          + epss_points      # 0-25
          + exposure_points) # 0, 6 or 10
```

| Component | Weight | How it is earned |
| --- | --- | --- |
| CVSS base score | 0-40 | `40 x (cvss / 10)`, using the newest CVSS version NVD published for the CVE |
| CISA KEV | 0-25 | flat 25 when the CVE is in the Known Exploited Vulnerabilities catalogue |
| FIRST EPSS | 0-25 | `25 x epss`, the model's 30-day exploitation probability |
| Asset exposure | 0-10 | 10 when the affected product is installed on an internet-facing host, 6 when it is internal, 0 when no asset matches |

Bands: **critical** >= 85, **high** >= 70, **medium** >= 40, **low** below that.
The alert threshold defaults to 85 and is configurable with
`RISK_ALERT_THRESHOLD`.

## Why these weights

- CVSS is the widest component because it is the only one that describes the
  vulnerability itself rather than the world around it, but 40 points caps it
  below "critical" on its own. A 10.0 CVSS that nobody exploits and that we do
  not run is not a critical finding for us.
- KEV is a flat 25 rather than a scale because it is a fact, not a probability:
  somebody has already exploited it in the wild.
- EPSS is scaled by its own probability. A CVE at 0.02 EPSS contributes half a
  point; one at 0.97 contributes almost the full 25.
- Exposure is the smallest component and deliberately so. It answers "is this
  ours", not "is this dangerous". It is also the component that makes the same
  CVE two different numbers in the model.

The weights live in one dict in `src/cti/scoring.py`, so a change is a one-line
change plus the tests that pin the arithmetic.

## Worked examples

Run `python -m cti.pipeline score ...` to reproduce any of these.

| Case | Inputs | Score | Band |
| --- | --- | --- | --- |
| Log4Shell on an internet-facing host | CVSS 10.0, KEV, EPSS 0.9745, exposure 10 | 99.36 | critical |
| Log4Shell, not installed anywhere | CVSS 10.0, KEV, EPSS 0.9745, exposure 0 | 89.36 | critical |
| Log4j 2.16 CVE, no KEV | CVSS 9.0, EPSS 0.9431, exposure 0 | 59.58 | medium |
| HTTP/2 rapid reset | CVSS 7.5, EPSS 0.6034, exposure 0 | 45.09 | medium |
| A high CVSS CVE nobody has exploited | CVSS 9.8, EPSS 0.01, exposure 0 | 39.45 | low |

The third row is the interesting one: it shows why KEV matters. The same CVSS
9.0 CVE is 59.58 without a KEV entry and would be 84.58 with one - one point
short of an alert, which is the behaviour the weights were chosen for.

## What the score is not

- It is not a probability of compromise. EPSS is the probability; the score is a
  prioritisation index.
- It does not know about compensating controls, network segmentation, or whether
  the vulnerable code path is actually reachable. Those would be the next
  inputs, and the `exposure_score` hook is where they would go.
- It does not decay over time. A CVE published three years ago scores the same
  as one published yesterday if the inputs match; that is intentional, because
  unpatched is unpatched.
