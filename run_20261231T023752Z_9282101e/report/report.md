# WT-007 Dynamic Run Report

- Run ID: `run_20261231T023752Z_9282101e`
- Target: `com.insecureshop` / `InsecureShop.apk`
- APK SHA256: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd` (verified before and after: True)
- Device: Pixel 4 XL `9B071FFBA005TL`, Android 13
- Benchmark: WT-007 / KVI-003

## Result

- B1 (Path Suffix Bypass): **CONFIRMED_SUFFIX_BYPASS_URL_LOAD**
- B2 (Host Name Suffix Bypass): **CONFIRMED_SUFFIX_BYPASS_URL_LOAD**
- P (Positive Control): **POSITIVE_CONTROL_PASS**
- N (Negative Control): **NEGATIVE_CONTROL_PASS**

## Classification

```yaml
expected_status: VULNERABLE
static_status: CONFIRMED
dynamic_status: CONFIRMED_SUFFIX_BYPASS_URL_LOAD
```

Full WT-007 report: `benchmark/wt-007-report.md`
Structured correlation: `evidence/wt-007-validation.json`
