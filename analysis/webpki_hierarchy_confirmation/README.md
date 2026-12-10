# Web PKI hierarchy-aware cross-event confirmation

This final confirmation builds on the previously validated Level 2.5 benchmark and the exploratory 2022–2023 Amazon-associated cross-event findings. It tests the general within-owner credential concentration phenomenon in the distinct 2025 Sectigo public TLS hierarchy migration, with root and subordinate owner attribution separately specified before examining the new archive outcomes.

## Design and measurement

The pre/post dates are 1 April 2025 and 1 December 2025. The April observation precedes the documented TLS cutovers on April 15 (EV), May 15 (OV), and June 2 (DV). The December observation captures a subsequent renewal window and is not assumed to represent the completion of all certificate migrations. [Official Sectigo timeline](https://www.sectigo.com/sectigo-public-root-cas-migration)

The population consists of uniquely matched website observations with a named issuer at both dates. The direct issuing public-key identity is recovered from the archived leaf and presented parent certificate after signature verification. Registry roles are derived separately from exact certificate fingerprint linkage to the entire previously downloaded CCADB report. We use CA Owner as the registry root/hierarchy owner and Subordinate CA Owner (falling back to CA Owner when blank) for the registry-attributed operator. These labels refer to the fixed report snapshot and are not independent proof of historical operations. The full registry prevents avoidable loss of newly appearing intermediates due to the narrower certificate-name subset used earlier.

The primary event group is the set of websites whose exact registry root owner is the Sectigo organization category at both dates. A secondary grouping within the primary decision further requires the exact subordinate operator to stay unchanged. The comparison groups apply the same unchanged-layer criteria to all other root owners. Conditional HHI weights each stable group according to the square of its fixed group size. Its value equals the probability of a matching direct issuer key conditional on drawing two observations from the same owner group. By construction, the organizational group assignments stay constant in these conditional comparisons.

The gates were frozen before reading endpoint outcomes. They require minimum population and 95% coverage, plus both event-specific and event-minus-comparator material change magnitudes of at least 0.05. A hierarchy migration can consolidate or diversify the issuing-key distribution, so either direction is permitted, provided that the exact root-stable and joint-stable comparisons agree in direction. A reported-organization audit independently measures coverage and disagreement between roles without requiring different roles to denote the same organization. All gates and definitions are in frozen_protocol.md. The primary event test is observational and does not establish causal effects.

The first 1,000 named issuer observations per date provided a schema and signature feasibility check; 999 and 997 verified directly and matched the registry under both roles. This pilot is a nonrepresentative prefix quality check and was not used to select dates or outcomes.

The original broad concentration reversal tests and the joint HHI decomposition are preserved as secondary scope assessments. They address whether the 2024–2025 population-level patterns repeat in this new period. The Level 3 decision follows the frozen primary hierarchy-aware mechanism gates.

## Confirmatory results

**All frozen primary gates passed.** The April and December input archives contain 832,526 and 780,530 rows, yielding 411,349 uniquely matched named-issuer observations. Direct issuer-key verification resolves 408,214 (99.24%) and 408,540 (99.32%) at the endpoints. Exact registry root and subordinate attribution resolves 408,144 (99.22%) and 408,353 (99.27%) respectively.

| Prespecified comparison | Event matched observations | Comparator matched observations | Event issuer-key HHI (April → December) | Comparator HHI change | Event-minus-comparator change |
|---|---:|---:|---:|---:|---:|
| Unchanged exact root owner | 25,092 | 344,611 | 0.364995 → 0.187672 | -0.009278 | -0.168045 |
| Unchanged exact root + subordinate owner | 25,092 | 344,540 | 0.365111 → 0.187732 | -0.009282 | -0.168097 |

Every root-stable event observation also retains the same exact subordinate-owner category across dates. The root-only event cohort is one normalized root-owner group; the joint cohort contains two distinct root/operator combinations and uses the frozen pair-weighted conditional measure. There are 35 and 40 comparator groups respectively. Event conditional HHI decreases by 0.17732 and 0.17738 (48.58% relative declines), with same-direction contrasts far beyond the 0.05 thresholds. The comparator changes by approximately 0.0093 in both comparisons.

The reported-organization audit contains 20,096 matched observations. Direct-key and both exact owner roles resolve 19,485 (96.96%) and 19,402 (96.55%) at the two dates; all resolved root attributions correspond to the event organization, and root/operator labels agree within this particular audit population. Its direct-key HHI change remains between -0.32935 and -0.25357 under conservative unresolved-identity bounds. This independently specified cohort sensitivity supports the direction using its full denominator.

| Frozen decision requirement | Outcome |
|---|---|
| Minimum event/comparator population in both comparisons | Pass |
| Overall and reported-organization key/owner coverage >=95% | Pass |
| Event conditional HHI change magnitude >=0.05 in both comparisons | Pass |
| Event-minus-comparator magnitude >=0.05 in the event direction | Pass |
| Direction agreement under stable root and stable joint ownership | Pass |

The same-owner conditional probability of observing different direct issuer key identities increased by approximately 17.74 percentage points under joint-stable attribution. This is an observed distributional change within the same attributed organizational groups, independent of whether the root owner and subordinate owner labels coincide. It does not establish that the policy caused every observation to change or that distinct keys represent distinct physical infrastructure.

## Secondary scope tests

The original pooled top-three reversal is inconclusive in the new 343,853-observation strict cohort under all eight owner linkage/convention combinations and missing-identity bounds. Its owner change envelope is -0.69 to +1.51 percentage points, and its direct key change is -0.98 to +0.50 pp. The stable-other HHI reversal is likewise inconclusive in 205,315 observations (owner change -0.00314 to +0.02680; key change -0.01070 to +0.00103). This is an important scope limitation consistent with the failed broad reversals in the earlier Amazon event.

For the 201,690 strict-other complete cases, exact operator-snapshot HHI (with the frozen event alias normalization) increases by 0.01204 and key HHI decreases by 0.00490. The point-estimate difference is +0.01693. The complete-case result is secondary and the conservative full-denominator bounds still determine the inconclusive scope decision. Thus the large event-cohort key-level shift can be muted by pooling diverse organizational populations.

The figure hierarchy_results.png shows the primary conditional changes and secondary complete-case concentration diagnostics. Dashed lines mark the primary material event-change threshold; the separate contrast gate is recorded in results.json.

## Cross-event synthesis and novelty decision

**Advance the general identity-granularity contribution to Level 3 under the agreed research rubric.** The initial benchmark and its separate-date confirmation showed robust opposing concentration trends and a large issuer-key concentration decline among websites with unchanged registry operator labels. The 2022–2023 Amazon event produced a strong exploratory same-owner result, but its prespecified event-owner classification failed; the post-outcome audit established constant root and subordinate owner labels for all 17,987 reported-organization event observations. This third, distinct policy window confirms the generalized within-owner concentration phenomenon with roles, population, thresholds and direction rule fixed before examining the outcomes. It avoids the prior attribution failure.

| Episode | Relevant fixed population | Evidence and interpretation |
|---|---|---|
| 2024–2025 initial and separate-date validation | 106,848 and 113,212 complete cases from stable other-header groups | Original robust broad owner/key reversal; 99.16% and 99.37% of the net issuing-key HHI decline accounted for arithmetically by owner-stable observations. |
| 2022–2023 Amazon-associated episode | 17,987 observations with both exact root and subordinate owners stable | Key HHI 1.000 → 0.391; exploratory attribution diagnostic after failed primary gate. |
| 2025 Sectigo hierarchy migration window | 25,092 matched event observations with both exact hierarchy roles stable | Conditional key HHI 0.365 → 0.188; comparator change -0.009; all prespecified gates passed. |

The principal empirical contribution is that the organizational concentration trend can obscure material redistribution at the issuing-credential level even when multiple independently attributed organizational roles stay fixed. The effect is demonstrable in multiple distinct historical episodes, and its magnitude depends on the selected population. Pair-weighted conditional key HHI and the exact joint HHI accounting provide interpretable measurement diagnostics. They are based on established probability concepts. The novelty is the systematic, matched longitudinal empirical evidence, including the prospectively fixed cross-event comparison and the boundaries of the broad reversal claim.

Prior work already measures certificate hierarchies, organizational CA concentration, and operational attribution, including Habib et al. (SIGCOMM 2025) and Ma et al. (USENIX Security 2021). The targeted novelty assessment found no directly duplicated combined matched cross-event and hierarchy-stable concentration analysis. General empirical novelty is credible; first-ever priority and top-tier publication acceptance are unestablished.

The evidence comes from one crawler platform and a fixed contemporary registry snapshot. The April baseline overlaps the endpoint of the earlier temporal pair, but the April–December 2025 interval is distinct and follows a different documented transition. Website population overlap is possible. The event comparison is observational, and there is no causal identification of the effect of an individual provider policy. Population-wide concentration signs remain context-dependent. Retain the fully validated Level 2.5 benchmark, the failed Amazon primary test, and the earlier checkpoints alongside this successful confirmation.

## Reproduction

Run these commands from the repository root with Python 3.11 or later. Download `01-04-2025.zip` and `01-12-2025.zip` from the [Crawler.Ninja archive index](https://scans.io/data/crawler.ninja/index.html) into Downloads. Keep the original filenames and ZIP format. Use the original full CCADB CSV in [provenance.json](provenance.json) or the pinned mirror below. The mirror SHA-256 is `0cb5aab5412c20c0a07145e1279dbc8972961db0639f058ac80c0a64e6d361f2`.

```bash
python3 -m pip install -r requirements.txt
mkdir -p build
curl -fL https://raw.githubusercontent.com/crtsh/ccadb_data/69c03809661d7cfe293554f7c717fac9e6d5b40c/data/AllCertificateRecordsCSVFormatV5 \
  -o build/ccadb.csv
python3 analysis/webpki_hierarchy_confirmation/measure_hierarchy.py \
  --archive-dir ~/Downloads --registry build/ccadb.csv --output build/sectigo_results.json
python3 analysis/webpki_hierarchy_confirmation/plot.py \
  --input build/sectigo_results.json --output build/hierarchy_results.png
```

The optional `--stream-downloads` flag reads the endpoint from a growing `.zip.part` and verifies the completed ZIP and member checksums before writing results. The April baseline must be a complete ZIP. Results contain aggregate counts and statistics.
