# Sigma engine (pySigma 0.11.23, OpenSearch backend 1.0.3)

**Validation:** one detection rule per entry; YAML parsed safely with aliases refused; logsource required; condition must resolve; 100 KB limit. Correlation rules and multi-document files are refused.

**Conversion:** only the OpenSearch Lucene backend. No field-mapping pipeline is applied, so field names must match the target index. A conversion failure is reported, never replaced by a guess. The acceptance test validated a converted query on OpenSearch 2.11.1 and ran it against three sample documents: the cluster matched the same single document as the local evaluator. That is one rule, not a general proof of equivalence.

**Local test evaluation** (the platform's own, over the pySigma condition tree): and/or/not, `1 of`/`all of`, wildcards, contains/startswith/endswith/all, cased, regular expressions (length-limited, nested quantifiers refused), CIDR, numeric comparison, null, keyword search. Field lookup is case-insensitive and handles dotted or nested keys. Anything else is refused with the name of the unsupported construct. Verify important rules on the target SIEM.

pyparsing is held below 3.2 because of mitmproxy; newer pySigma releases require a newer pyparsing.
