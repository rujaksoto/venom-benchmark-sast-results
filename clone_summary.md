# Fresh Clone Summary - 102 CVE Entries

## Overview
- **CSV Entries**: 102 CVEs
- **Unique Repositories**: 87
- **Clone Success**: 102/102 (100%)
- **Manual Verification Needed**: 8 repos

## Why 87 repos instead of 102?
Some repositories appear multiple times with different CVEs:
- basecamp/trix: 4 CVEs
- tornadoweb/tornado: 2 CVEs
- sveltejs/kit: 2 CVEs
- And others...

The script correctly clones each unique repository only once.

## Repos Needing Manual Verification (8)

1. **imputnet/cobalt** - Target: < 10.2.1
   - Actual: branch:main
   - Issue: No tags found, GHSA unsuccessful

2. **jqlang/jq** - Target: 1.8.0
   - Actual: jq-1.8.1-30-gea9e41f
   - Issue: Specific version tag not found

3. **nuxt/nuxt** - Target: >3.0.0 < 3.16.0
   - Actual: v4.2.2-102-g1170db47d
   - Issue: GHSA checkout may be newer than expected

4. **grpc/grpc-node** - Target: >=1.10.0, <1.10.9
   - Actual: grpc-tools@1.13.1-8-g164d14f2
   - Issue: Version mismatch, needs verification

5. **coollabsio/coolify** - Target: < v4.0.0-beta.374
   - Actual: v4.0.0-beta.460-15-gf6a59fa2d
   - Issue: On newer version

6. **Significant-Gravitas/AutoGPT** - Target: < 0.6.1
   - Actual: autogpt-platform-beta-v0.6.40-2-g4a7bc006a
   - Issue: Version mismatch

7. **gojue/ecapture** - Target: >=1.22.0-0,<1.22.4
   - Actual: v1.5.2
   - Issue: On older version than expected

8. **rust-lang/rust** - Target: < 1.81.0
   - Actual: 1.0.0-beta-274168-g0d162b25edd
   - Issue: Very old version, needs verification

## Next Steps
1. Review and manually fix the 8 repos above
2. Run SAST scans on successfully cloned repos
3. Document findings
