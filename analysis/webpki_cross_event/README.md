# Web PKI cross-event concentration validation

This milestone tests whether the Level 2.5 identity-granularity result from the 2024–2025 study generalizes to a distinct event, with a precisely defined stable-owner comparison and joint-distribution measurement diagnostic. The previous discovery and confirmation artifacts are preserved.

## Study design

Amazon publicly announced a change in ACM intermediate-CA allocation in September 2022, beginning on October 11, 2022. We selected September 1, 2022 and December 1, 2023 archive dates using the announcement and renewal window. The dates are distinct from both 2024–2025 comparisons. The event is documented in the [AWS announcement](https://aws.amazon.com/blogs/security/amazon-introduces-dynamic-intermediate-certificate-authorities/).

The primary cohort matches unique websites present with named issuer information at both endpoints. It groups observations by unchanged registry-attributed operator-snapshot owner, using a common Amazon event category for two registry organization label variants. The comparator consists of all other unchanged-owner observations. Within an owner group, the direct-issuer public-key HHI is the probability that two draws from the group present the same observed issuing-key identity. Comparator-specific HHIs are weighted by squared fixed owner-group counts, corresponding to the conditional same-key probability among draws known to belong to the same owner.

The prespecified gate requires a material event decline of at least 0.05 and a decline exceeding the comparison group's by at least 0.05, with conservative bounds for unknown keys, samples of at least 1,000 event and 10,000 comparison observations, direct-key coverage of at least 95%, and agreement/coverage with the reported issuer organization sensitivity. Exact registry attribution is the primary definition. The original name-based attribution test remains reported. Owner labels are observed registry categories, and membership is not proof of ACM use. The full frozen design and the pre-outcome amendment are in frozen_protocol.md.

A separate retrospective measurement applies the joint owner/key accounting to the original May 2024–March 2025 pair and checks its original aggregate metrics exactly. The new and old data come from published Crawler.Ninja archives. All certificate signatures are checked locally using the predecessor code. Only aggregate statistics persist. The comparator and historical endpoints are observational and do not identify a causal treatment effect.

## Independent aggregate proxy and attribution limitation

The earlier annual HTTP Archive export contains independently collected June 2022 and July 2023 issuer display-name counts. These months were frozen before inspecting frequencies for the new proxy. The source contains 5,326,542 and 12,228,648 desktop observations and 7,788,189 and 16,012,427 mobile observations at the two dates. The name-only pre-event attribution is ambiguous for 149,674 desktop observations and 177,525 mobile observations with a candidate event owner among multiple registry candidates. The event group has no uniquely resolved source observations at either endpoint under this frozen name-only mapping, so the intended proxy comparison is unavailable. Total registry mapping coverage is 77.02% and 82.98% on desktop and 73.88% and 81.09% on mobile.

This is a structural limitation of the source display-name attribution and the fixed registry subset. It motivates using exact certificate linkage. The original main event plan used name-based owner grouping, and was amended before inspecting the newly downloaded archives, preserving the original dates, effect thresholds and sample/quality gates. The main exact-key test uses the reported-organization cohort as a coverage and sensitivity check. The failed independent-source proxy is recorded in annual_proxy_results.json and proxy_protocol.md.

## Joint owner-key concentration diagnostic

Let H_o, H_k, and H_j denote HHI over observed owner, directly verified key, and joint (owner,key) identities respectively, on the same fixed complete-case population. Then

H_k = H_o - (H_o - H_j) + (H_k - H_j).

H_o - H_j is the probability of a pair of independently drawn observations with the same owner and distinct directly observed issuer key. H_k - H_j is the probability of the same key and distinct registry-attributed owners. The change in these terms decomposes the observed difference between owner and key concentration exactly. The normalized first term (H_o - H_j)/H_o measures different-key pairing conditional on a common registry owner. The identities follow directly from standard probability definitions. They distinguish the effect of aggregation from assumptions of perfectly nested owner-key mappings.

Conservative change envelopes derived from the existing aggregate results establish that for the broad stable-other category, the difference between owner HHI and issuing-key HHI grew by +0.16310 to +0.21863 during May 2024–March 2025, and +0.16396 to +0.21921 during April 2024–April 2025. Pooled HHI gap changes remain inconclusive at those dates. The new exact joint accounting uses a common complete-case denominator and complements those full-cohort bounds.

The original-pair re-scan reproduced every saved concentration interval and known-identity count for the strict pooled and other-header cohorts. On the strict-other complete-case population (106,848 observations), owner HHI increased from 0.34789 to 0.36621, while direct-key HHI decreased from 0.30000 to 0.12570. The same-owner/distinct-key pairing probability among all pairs rose by 0.19262. The same-key/distinct-owner term was zero in these observed endpoints under the exact snapshot attribution. Conditional on sharing a registry-attributed owner, the probability of two distinct observed issuer-key identities rose from 13.77% to 65.68%, a 51.91 percentage-point change. This is the quantitative link between the original concentration reversal and within-owner observed credential redistribution.

## Independent-event results

The 2022–2023 archives contained 824,396 and 815,277 rows. The complete matched named-issuer population was 321,642 observations. The strict matched cohort contained 260,866 and its stable-other subset contained 172,760.

**The frozen primary gate did not pass.** The reported-issuer-organization event cohort contained 17,987 observations, all with verified issuing keys and resolved exact registry operator attribution at both dates. Its conditional issuing-key HHI decreased from 1.00000 to 0.39111. The comparator of 208,601 observations representing 147 other stable reported-organization groups had a change between -0.02612 and -0.01652. The event-minus-comparator change of -0.59237 to -0.58276 exceeds the prespecified material contrast by a wide margin.

However, zero percent of the exact-mapped event observations agreed with the assumed Amazon subordinate-operator category at either endpoint. The exact owner-defined event cohort therefore contained zero eligible paired observations, and the original common-name cohort was likewise empty. The exact linkage resolves these observations, so this failure is an attribution inconsistency, not missing verification. The CCADB distinguishes subordinate ownership and parent ownership; its fields may reflect organizational relationships that differ from X.509 display names. [Field definitions](https://www.ccadb.org/cas/fields)

| Attribution convention | Event N | Conditional issuer-key HHI change | Comparator change | Frozen status |
|---|---:|---:|---:|---|
| Reported issuer organization | 17,987 | -0.60889 | -0.02612 to -0.01652 | Failed owner agreement |
| Common-name-linked registry operator | 0 | Unavailable | -0.02670 to -0.01492 | Insufficient event cohort |
| Exact-certificate registry operator | 0 | Unavailable | -0.02983 | Insufficient event cohort |

The broad original reversals also fail to replicate in this different episode. In the strict pooled cohort, owner top-three share decreases by 1.51–10.85 percentage points, and directly verified key top-three share decreases by 5.84–7.77 points. In the broad stable-other group, the owner-HHI change envelope spans -0.07229 to +0.05159 while directly verified issuer-key HHI increases by 0.00402–0.03244. These results establish an important scope boundary.

On the 164,538 complete-case stable-other observations, owner HHI increases by 0.01656 and key HHI increases by 0.01695. Their owner–key gap changes by -0.00039. Conditional different-key pairing among same-owner observations declines from 16.54% to 15.60%. The broad concentration discrepancy of the 2024–2025 episode is therefore context-dependent. The near-zero broad HHI gap change can coexist with substantial redistribution in a narrower reported-organization event cohort.

The population and key-verification feasibility checks were strong. The distinct-event confirmation failure is primarily attributable to the prespecified owner classification and the absence of the original broad signs, rather than a data-access or key-coverage failure. The supplementary attribution diagnostic explicitly retains its exploratory status.

## Post-outcome attribution diagnostic

The focused re-scan exactly reproduced the full 17,987-observation reported-organization cohort and its key-HHI change. Under exact-certificate linkage, every observation retained both its subordinate-operator and its root-owner category over time. The root-owner attribution coincides with the event organization for every observation at both endpoints, whereas the subordinate-operator attribution differs from the root-owner attribution for every observation at both endpoints. No assumption of actual operational control is required for these registry-label facts.

| Measure on the reported-organization event cohort | Exact subordinate-operator attribution | Exact root-owner attribution |
|---|---:|---:|
| Exact owner resolved at both endpoints | 17,987 | 17,987 |
| Same attributed owner at both endpoints | 17,987 | 17,987 |
| Attributed owner matches the event organization at both endpoints | 0 | 17,987 |
| Owner HHI change | 0.00000 | 0.00000 |
| Issuing-key HHI change in the constant-owner subset | -0.60889 | -0.60889 |

Thus the issuing-key concentration change is robust within the observed stable owner population under both exact registry ownership conventions. The different-key probability conditional on a common owner increases by 60.89 percentage points in this cohort (from 0 to 60.89%). It is a distinct historical example of aggregate organizational concentration concealing substantial credential-level redistribution. The root-versus-subordinate attribution discrepancy also illustrates why the meaning of organizational grouping needs to be explicit.

This diagnostic was selected after learning that the original classification gate failed. It explains that failure and corroborates the mechanism; it does not retrospectively pass the frozen primary test. The old and new broad populations also show genuinely different directions of change. See attribution_diagnostic.md and attribution_diagnostic_results.json.

## Novelty decision

The initial independent-event confirmation did not meet the frozen primary gate, and the two broad direction reversals did not reproduce. Preserve the fully validated Level 2.5 checkpoint as the defensible fallback. The new evidence substantially strengthens the candidate Level 3 mechanism and measurement contribution: a distinct earlier policy episode exhibits a large, verified key-level concentration change while both registry-root and subordinate-owner identity stay constant, with the post-outcome attribution audit explaining why the original event-owner assumption failed. The broader original sign reversals remain population- and episode-specific.

A conservative rating remains strong Level 2.5, with a credible but still incompletely confirmed Level 3 candidate. To advance to a fully confirmed Level 3 under a frozen design, predefine root-owner, subordinate-operator, and observed-issuer identities separately in a different documented event and test that interpretation without revising the attribution rule after observing the results. Existing empirical findings and all negative outcomes should be retained. The same crawler platform supplied both direct-key datasets; the independently collected annual proxy lacked sufficient resolved event attribution. Publication priority and top-tier acceptance are unestablished.

The targeted literature search confirms prior work on certificate ownership attribution, longitudinal intermediate-chain measurements, and organizational centralization. The new candidate contribution is the empirical, cross-event comparison of identity-granularity-dependent concentration and the quantified stable-owner mechanism. The simple joint HHI identity is standard mathematics.

## Reproduction

Run these commands from the repository root with Python 3.11 or later. Download `01-09-2022.zip` and `01-12-2023.zip` from the [Crawler.Ninja archive index](https://scans.io/data/crawler.ninja/index.html) into Downloads. Keep the original filenames and ZIP format. The earlier-window rerun also requires `01-05-2024.zip` and `01-03-2025.zip`. See [provenance.json](provenance.json) for the archive hashes.

```bash
python3 -m pip install -r requirements.txt
mkdir -p build
python3 analysis/webpki_cross_event/measure_event.py \
  --archive-dir ~/Downloads --output build/event_results.json
python3 analysis/webpki_cross_event/attribution_audit.py \
  --archive-dir ~/Downloads --output build/attribution_diagnostic_results.json
python3 analysis/webpki_cross_event/measure_event.py --phase prior \
  --archive-dir ~/Downloads --output build/prior_results.json
python3 analysis/webpki_cross_event/plot.py \
  --event build/event_results.json --audit build/attribution_diagnostic_results.json \
  --prior build/prior_results.json --output build/cross_event_results.png
```

For the optional annual proxy, export the [`tls_ca_issuers_pages_over_time` worksheet](https://docs.google.com/spreadsheets/d/1TLYRfNRbFu4fWwWvG4zhcRXkQ8-aZTxszgsEWjYATpA/edit?gid=1989503392#gid=1989503392) from the 2025 Web Almanac as CSV. Use the first six source columns, retain their headers and rows with blank issuer names, and save the file as `issuer_annual_counts.csv`. The proxy uses the included CCADB subset.

```bash
python3 analysis/webpki_cross_event/annual_proxy.py \
  --input ~/Downloads/issuer_annual_counts.csv --output build/annual_proxy_results.json
```

The optional `--stream-downloads` flag on `measure_event.py` reads a growing `.zip.part` and checks the completed ZIP metadata and member checksums before writing results. The result files contain aggregate counts and statistics. See [novelty_review.md](novelty_review.md) for related work and [pilot_quality.json](pilot_quality.json) for the signature-coverage pilot.
