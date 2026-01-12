# Venom Benchmark SAST Analysis Results

Comprehensive SAST (Static Application Security Testing) analysis of 87 repositories from the Venom benchmark using **Semgrep** and **SonarQube**.

## 📊 Summary

- **Repositories Analyzed**: 87 repos
- **Total CVEs**: 102 vulnerabilities
- **Tools Used**: Semgrep, SonarQube Community Edition
- **Detection Results**:
  - **Semgrep**: 90/102 CVEs detected (88.2%)
  - **SonarQube**: 77/102 CVEs detected (75.5%)

## 📁 Project Structure

```
├── 1_clone_and_scan.py          # Script 1: Clone repositories at vulnerable versions
├── 2_sast_scan.py               # Script 2: Run SAST scans (Semgrep + SonarQube)
├── 3_analyze_results.py         # Script 3: Analyze results and generate tables
├── venom_benchmark_final_with_versions.csv  # Original dataset (102 CVEs, 87 repos)
└── sast_results/full_scan/
    ├── cve_detection_matrix.csv      # Table 1: CVE-by-CVE detection results (102 rows)
    ├── severity_distribution.csv     # Table 2: Repo severity breakdown (87 rows)
    ├── analysis_summary.md           # Human-readable analysis report
    └── scan_summary.json             # Scan metadata
```

## 🚀 Usage

### Prerequisites
- Python 3.8+
- Semgrep CLI
- SonarQube server (Community Edition)
- Git

### Running the Pipeline

**Step 1: Clone repositories**
```bash
python3 1_clone_and_scan.py --clone-only
```

**Step 2: Run SAST scans**
```bash
python3 2_sast_scan.py --output-dir sast_results/full_scan
```

**Step 3: Analyze and generate tables**
```bash
python3 3_analyze_results.py --input-dir sast_results/full_scan
```

## 📈 Key Results

### CVE Detection Summary

| Tool | CVEs Detected | Detection Rate | Confidence Distribution |
|------|---------------|----------------|------------------------|
| Semgrep | 90/102 | 88.2% | High: 0, Med: 0, Low: 90 |
| SonarQube | 77/102 | 75.5% | High: 0, Med: 0, Low: 77 |

### Top Findings by Repo

- **jsPDF**: 8,680 SonarQube findings, 143 Semgrep findings
- **webpack**: 7,704 SonarQube findings, 48 Semgrep findings
- **FreshRSS**: 7,000 SonarQube findings, 83 Semgrep findings (6 CVEs)
- **gogs**: 6,090 SonarQube findings, 275 Semgrep findings
- **gpt_academic**: 6,075 SonarQube findings, 73 Semgrep findings

## ⚠️ Methodology & Limitations

**Matching Approach:**
- CVE detection is **probability-based**, not definitive
- Matches based on CWE categories and severity levels
- "Low Confidence" means: tool found high/critical security issues, but CWE tags don't match CVE exactly

**What the results show:**
- ✅ Both tools are effective at finding security issues in known-vulnerable codebases
- ❌ Cannot confirm findings are the exact CVE vulnerabilities without manual inspection

**For more accurate matching:**
- Use patch diff analysis to identify exact vulnerable lines
- Compare SAST findings to those specific locations
- See discussion in commit history

## 📝 Notes

- Large scan result JSON files (~283MB) are excluded from this repository
- Only analysis summaries, tables, and scripts are included
- Individual scan results available on request

## 🔗 References

- Venom Benchmark: https://github.com/cmu-sei/venom-benchmark
- Semgrep: https://semgrep.dev/
- SonarQube: https://www.sonarsource.com/products/sonarqube/

---

**Generated**: January 2026
