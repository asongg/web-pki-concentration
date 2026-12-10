# Web PKI identity-granularity confirmation

This milestone follows the earlier granularity discovery and preserves the completed multi-provider benchmark. It promotes two previously prespecified secondary findings into explicit confirmation hypotheses and examines how the observed issuer-key concentration change relates to changes in registry-attributed owner.

## Protocol and execution

The frozen protocol specifies two distinct tests. For the complete strict matched pool, the CA-owner top-three share must increase while the directly verified issuing-key top-three share decreases. For the stable other-header cohort, CA-owner HHI must increase while direct issuer-key HHI decreases. Each test uses the full cohort denominator, missing-identity bounds, and all four normalization conventions under both name and exact-certificate registry linkage. The confirmation gate also requires at least 10,000 paired observations and 95% direct-key coverage at each endpoint.

Separate-date validation uses 1 April 2024 and 1 April 2025 historical Crawler.Ninja archives. Those dates were fixed before any new outcome analysis. The source server could not initially be reached from this session. The user supplied the requested historical ZIPs through local downloads; the interim test on the original two archives was completed while those downloads progressed. A matched sample excluded from the discovery cohort tests the pooled top-three result on disjoint observations from the original dates. It includes legacy, missing, or changing Server labels. The original stable-other cohort is also used for a mechanism diagnostic.

The source dataset is a crawler snapshot and the Server-header labels are imperfect provider proxies. Stable other-header membership means the broad known non-Cloudflare, nonlegacy category at both endpoints, allowing the actual header strings to differ. Registry-attributed owner measures depend on CCADB coverage and attribution conventions. The confirmed signature identifies a directly presented issuing certificate key for the archived leaf. Historical public-key identity and organizational attribution do not establish operational independence, availability, or actual browser trust decisions.

## Interim results on original dates

The full local scan reprocessed 419,751 and 830,695 input rows. All strict-cohort sizes, known-identity counts, and aggregate HHI/top-share intervals at the owner, issuing-key and exact issuing-certificate levels matched the prior milestone exactly. The excluded header-category cohort contains 34,806 additional uniquely matched website observations with named issuers at both dates.

| Test population | N | Measure | Owner change, eight-convention envelope | Verified issuing-key change | Gate |
|---|---:|---|---:|---:|---|
| Original strict pool | 175,589 | Top-three share (pp) | +0.47 to +3.71 | -4.39 to -2.69 | Reproduced |
| Original stable other-header group | 109,059 | HHI | +0.00121 to +0.03522 | -0.18341 to -0.16189 | Reproduced |
| Original excluded disjoint cohort | 34,806 | Top-three share (pp) | -2.24 to +2.00 | -5.09 to -3.53 | Inconclusive |

The excluded group has 99.06% and 99.38% direct-key coverage; the owner sign differs with ownership handling. Snapshot owner conventions have definite negative changes for most mappings, while historical conventions are positive or inconclusive. The paired population includes 20,538 observations with unknown Server labels at both dates and a mixture of other missing, legacy or changing labels. The direct-key decline is robust in this new population, but the full owner/key sign reversal is not. The original claim must retain the strict-cohort scope.

### Stable-owner mechanism

In the original stable-other-header group, 106,848 of 109,059 observations (97.97%) have both direct keys and exact-certificate operator-snapshot attribution resolved at both endpoints. Of these, 99,013 retain their owner and 7,835 change owner labels.

Within the constant-owner subset, direct-key HHI decreases from 0.32703 to 0.12695, a change of -0.20008. Organizational concentration is fixed by construction in this subset. Its reduction in observed issuer-key concentration establishes that the large key-level shift does not require reassignment across owner categories.

The complete-case HHI of the entire other-header cohort changes from 0.30000 to 0.12570. The net change of -0.17430 decomposes exactly as follows.

| Observed transition category | Symmetric HHI contribution |
|---|---:|
| Stable registry-attributed owners | -0.17284 |
| Changed registry-attributed owners | -0.00146 |
| Total | -0.17430 |

For reproducibility, let H(S+R) be the HHI evaluated from the sum of the stable-owner count vector S and changed-owner count vector R, using the same complete-case denominator in every combination. The stable-owner contribution is the average of H(S1+R0)−H(S0+R0) and H(S1+R1)−H(S0+R1). The changed-owner contribution uses the complementary replacements. Their sum is the exact total HHI change.

Stable-owner observations account for 99.16% of the arithmetic net decline. This is a discrete matched-population accounting result, independent of the ordering of the two count replacements. It is not a causal estimate or a measure of infrastructure independence. The mechanism is consistent with redistribution among issuing credentials under the same registry-attributed owner.

## Confirmatory separate-date evaluation

**Both frozen directional hypotheses pass.** The April 2024 and April 2025 archives contain 448,041 and 832,526 input rows. The strict matched cohort has 185,383 observations, of which 115,628 belong to the broad stable-other-header category. Direct-issuer key verification resolves 99.07% and 99.21% of the full strict population at the two dates, and 98.51% and 98.74% of the stable-other population. Exact-fingerprint operator-snapshot attribution resolves 99.01% and 99.15% of the full strict population. Wherever both name and certificate linkage resolve, there are zero disagreements for all four tested owner conventions.

| Frozen hypothesis | Population | Eight-convention CA-owner change | Verified issuing-key change | Decision |
|---|---:|---:|---:|---|
| H1. Pooled top-three share (pp) | 185,383 | +0.82 to +3.99 | -2.44 to -0.72 | Confirmed |
| H2. Stable other-header HHI | 115,628 | +0.00606 to +0.03964 | -0.17957 to -0.15790 | Confirmed |

Every owner interval is strictly positive and the key intervals are strictly negative for both primary metrics. These bounds keep unknown identities in the full fixed denominators. The earlier introduction of exact certificate registry linkage and independent issuer-name corroboration is strengthened by the new archival observations. The alternative dates were selected before reading these new outcomes.

The separate-date excluded cohort contains 39,543 matched observations. Its key-level top-three change is -3.75 to -2.22 pp; its owner change envelope is -1.61 to +2.48 pp. It provides a second inconclusive result for generalizing the pooled reversal to the excluded-label population. This is a scope condition, and the owner-key reversal claim remains limited to the strict matched population.

### Replication of stable-owner accounting

| Measure for stable-other observations | May 2024–March 2025 | April 2024–April 2025 |
|---|---:|---:|
| Complete cases | 106,848 | 113,212 |
| Complete-case coverage | 97.97% | 97.91% |
| Same exact registry-attributed owner | 99,013 | 103,223 |
| Changed exact registry-attributed owner | 7,835 | 9,989 |
| Issuing-key HHI change within stable-owner subset | -0.20008 | -0.20303 |
| Complete-case issuing-key HHI change | -0.17430 | -0.17033 |
| Stable-owner contribution | -0.17284 | -0.16926 |
| Changed-owner contribution | -0.00146 | -0.00107 |
| Stable-owner fraction of the net HHI decline | 99.16% | 99.37% |

The two observed periods show a consistent mechanism. Concentration of directly observed issuing keys declines substantially even in observations for which the organization attributed by the exact-certificate registry mapping stays fixed. Across the broader complete-case cohort, nearly all of the net key-HHI decline is accounted for by these stable-owner observations.

The chart in confirmation_results.png visualizes the results. Intervals show unresolved-identity bounds and convention envelopes, with dots marking their midpoints. The right panel shows the contributions from the two transition categories.

## Novelty and decision

The confirmation evidence supports upgrading the identity-granularity extension from discovery to a principal empirical result of the study. The completed multi-provider benchmark remains a valuable foundation and fallback. The candidate contribution consists of two distinct historical endpoint comparisons with matching sign reversals under multiple identity conventions, paired with an aggregate decomposition showing that the large observed credential-level decline occurs predominantly among websites with unchanged registry-attributed owners. The negative/inconclusive excluded-cohort findings sharpen the population scope.

The prior literature already establishes measurement of certificate authorities, intermediate certificate distributions and ownership normalization. Ma et al. (USENIX Security 2021) specifically establish why inferred operational control and certificate subjects can differ. Oakes et al. (TMA 2019) measure longitudinal client-observed certificate chains. Habib et al. (SIGCOMM 2025) establish cross-layer concentration measurements and describe provider-associated CA choice as an open causal question. The present result adds a concrete matched longitudinal comparison of trends across organizational and observed credential levels, as well as the empirical stable-owner accounting. The additional literature review and references are in novelty_update.md.

The distinct endpoint dates provide temporal robustness on the same crawler platform and span the same broad historical episode. There may be substantial overlap in website membership. This is not an independent policy event or an independent direct-key collection platform. The registry subset is fixed across analyses and both label methods may share attribution error. The excluded-cohort sensitivity precludes asserting a universal reversal. The findings do not identify any causal provider-policy effect or independence of physical credential infrastructure.

I would retain the validated concentration benchmark and make this narrowly formulated identity-granularity result central to the research paper. A separate historical collection platform, or another provider-associated CA transition with exact chain records, would further strengthen external validity. The targeted novelty review found no direct duplicate of the combined empirical contribution, with substantial related work and no guarantee of publication priority.

## Reproduction

Run from the same workspace as the previous milestones. The `confirm.py` script reuses the previous matched-replication parser, original CCADB subset, certificate verification implementation, and concentration interval functions. Required Python dependency is cryptography. The input archive is compressed SQL read as data; it is never executed. All host and public-key labels remain in memory and only aggregate measurements are written.

- Local interim validation: `python3 work/webpki_granularity_confirmation/confirm.py --phase local`
- Separate-date validation using the frozen archives: `python3 work/webpki_granularity_confirmation/confirm.py --phase temporal --archive-dir ~/Downloads`

The default input and helper source folders are `work/webpki_matched_independent` and `work/webpki_chain_granularity`. Use `--source` and `--chain-source` if those earlier milestone folders were extracted elsewhere. The archive-directory argument points to the directory containing the unmodified ZIPs. The script refuses an incomplete frozen pair. Its output is local_results.json or temporal_results.json. There are no network requests in the analysis.

The predecessor reports and benchmark data are available in the previously delivered `webpki_chain_granularity_novelty_milestone.zip` and `webpki_matched_replication_schema_probe.zip` / `webpki_independent_matched_replication.zip` packages. The raw archives are already in the local workspace for the original pair and in Downloads for the separate-date pair. They are not reproduced in this small milestone bundle. Archive names, sizes, SHA-256 digests and ZIP member checksums are recorded in provenance.json.
