# Separate-event validation plan

Frozen before inspecting any outcomes from the new archive dates. The owner-assignment method was amended before the new archive analysis in response to the registry ambiguity discovered in the separately frozen HTTP Archive proxy. The original dates, population and effect-size thresholds are unchanged; the original name-based test is still reported.

The completed 2024–2025 Web PKI benchmark establishes two owner/credential concentration reversals under the strict matched cohort and shows that nearly all of the stable-other cohort's observed direct-issuer HHI decline is accounted for by websites whose registry-attributed owner stays unchanged. This extension tests whether the mechanism generalizes to another provider, another policy, and another period.

## Event and dates

Amazon announced on September 14, 2022 that certificates obtained through ACM from October 11, 2022 onward would be issued from multiple Amazon-managed intermediate authorities. The event predates the 2024–2025 discovery episode. Use the Crawler.Ninja September 1, 2022 and December 1, 2023 historical archives. The first is before announcement; the second is more than a year after the change, allowing time for certificate renewal. Dates are fixed on announcement timing, rather than outcome or concentration inspection. [Official announcement](https://aws.amazon.com/blogs/security/amazon-introduces-dynamic-intermediate-certificate-authorities/)

## Primary confirmation

Match unique canonical website observations with named issuer information at both dates. Use the same CCADB registry subset and exact-certificate operator-snapshot linkage as the primary owner attribution. Treat the registry labels 'Amazon' and 'Amazon Trust Services' as one event organization, solely for this event grouping. A stable owner group contains observations with the same resolved owner category at both endpoints. For missingness and attribution sensitivity, define a separate candidate cohort with the same reported issuer organization at both dates, using the same Amazon aliases plus official LLC spelling variants. The original common-name registry linkage is retained as an additional diagnostic. The event group is the stable Amazon category; the comparator comprises every other stable owner group. There is no Server-header filter for this primary event test. Registry attribution of Amazon does not establish that every certificate used ACM or that a site used a particular AWS service.

For each stable owner group, form the HHI over directly verified issuer public-key identities with the full matched-group denominator and arbitrary bounds for missing identities. For the comparator, use the pair-weighted conditional issuer-key HHI across its stable owner groups, with fixed weights n_o^2 / sum(n_o^2), because it corresponds to the probability of the same issuer key conditional on a same-owner pair of independently sampled observations. This compares credential concentration conditional on unchanged organizational membership; owner shares are fixed within the categories by construction.

Primary success requires all these criteria:
- At least 1,000 event observations and 10,000 comparator observations, with >=95% direct-key coverage at each date in both groups.
- The observed event group's issuer-key HHI decreases by at least 0.05 on the zero-to-one scale, even at the upper missing-identity bound.
- The event decrease exceeds the comparator decrease by at least 0.05, even under conservative opposite bounds.
- The reported-issuer-organization event group independently meets the sample, key-coverage, decline and comparator contrast conditions. Exact-certificate linkage resolves >=95% of the reported-organization event observations at both endpoints and agrees with the event grouping in >=99% of resolved cases. The reported-organization comparator is likewise grouped by fixed reported organization labels, with the same pair weighting. Report the original common-name registry test with the original gates, but its ambiguous pre-event display identity is a diagnosed attribution limitation.

This design tests a materially greater credential-level redistribution in the event group amid a constant observed owner. The contrast describes observed differences across stable groups and is not a causal estimate, because timing and composition may differ. No inference about actual common infrastructure, outages, attack opportunities or risk is part of the study.

## Secondary measurement tests

On the entire strict matched cohort (stable exact Cloudflare category or stable broad other known nonlegacy category), and its stable-other subset, compute the original HHI and top-three changes under all eight owner linkage/convention combinations, preserving missing-identity bounds. Record whether the original two directional reversals independently appear in this episode, without using them to redefine the event-specific primary test. Also compute the conservative owner-HHI-minus-key-HHI change envelope, including the original two validated periods from their already saved aggregate results.

On both the original May 2024–March 2025 and separate-event fixed complete-case strict cohorts, construct joint distributions of exact-certificate registry owner and directly verified issuer-key identity at each date. For H_owner, H_key and H_joint (HHI of joint owner-key categories), H_owner-H_joint is the probability of drawing two observations with the same owner but distinct key, and H_key-H_joint is the probability of same key but distinct owner. Therefore H_key = H_owner - (H_owner-H_joint) + (H_key-H_joint). Report exact aggregate differences and change decomposition. This algebra is an established consequence of the definition of HHI, used as a measurement diagnostic rather than a claimed novel mathematical result.

After freezing the original name-based plan, the independent annual issuer-name proxy was unavailable because the pre-event common name has valid registry records belonging to more than one owner category. This structural ambiguity was documented, and the primary exact linkage and reported-organization sensitivity were frozen before reading either new archive. The effect sizes and sample/coverage thresholds remain unchanged.

If all primary gates pass, the event provides distinct-event confirmation of the within-owner concentration phenomenon, supporting the Level 3 candidate. The original broad sign reversals remain scoped to the earlier episode unless the secondary tests also pass. If the primary test fails, report the reason transparently and preserve the Level 2.5 benchmark. Temporal data come from the same crawler platform, so platform-independent validation remains separate.

Only aggregate historical statistics are retained. No identities, rankings, site records, or certificate materials are exported.
