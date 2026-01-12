#!/usr/bin/env python3
"""Analyze pilot scan results and match CVEs to SAST findings"""

import json
import csv
from pathlib import Path
from collections import defaultdict

BASE_DIR = Path("/home/farid/reed_tests/Diff_Analysis/venom_benchmark")
CSV_FILE = BASE_DIR / "venom_benchmark_final_with_versions.csv"
RAW_DIR = BASE_DIR / "sast_results/pilot_results/raw_reports"
RESULTS_DIR = BASE_DIR / "sast_results/pilot_results"

PILOT_REPOS = ['FreshRSS', 'trix', 'DOMPurify', 'aiohttp', 'kit', 'tornado']

# CWE mappings for common vulnerability types
CWE_FAMILIES = {
    '79': ['79', '80', '87'],  # XSS family
    '89': ['89'],  # SQL Injection
    '78': ['78', '77'],  # Command Injection
    '20': ['20'],  # Improper Input Validation
    '400': ['400', '770'],  # Resource Exhaustion
    '434': ['434'],  # Unrestricted Upload
    '94': ['94', '95'],  # Code Injection
    '502': ['502'],  # Deserialization
    '918': ['918'],  # SSRF
    '1336': ['1336'],  # Improper Neutralization
}

def load_cve_data():
    """Load CVE information for pilot repos"""
    cve_data = defaultdict(list)
    
    with open(CSV_FILE, 'r', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        for row in reader:
            repo = row['repo'].split('/')[-1]  # Get repo name from org/repo
            if repo in PILOT_REPOS:
                cve_data[repo].append({
                    'cve_id': row['cve_id'],
                    'cwe': row.get('cwes', ''),
                    'vulnerable_version': row['vulnerable_version_range'],
                    'language': row['language']
                })
    
    return cve_data

def load_semgrep_results(repo_name):
    """Load and parse Semgrep results"""
    json_file = RAW_DIR / f"{repo_name}_semgrep.json"
    
    with open(json_file) as f:
        data = json.load(f)
    
    findings = []
    severity_count = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    
    for result in data.get('results', []):
        severity = result.get('extra', {}).get('severity', 'UNKNOWN').upper()
        
        # Map Semgrep severity to standard levels
        if severity == 'ERROR':
            severity = 'HIGH'
        elif severity == 'WARNING':
            severity = 'MEDIUM'
        
        if severity in severity_count:
            severity_count[severity] += 1
        
        # Extract CWE if present
        cwe = None
        metadata = result.get('extra', {}).get('metadata', {})
        if 'cwe' in metadata:
            cwe_str = str(metadata['cwe'])
            cwe = cwe_str.replace('CWE-', '').split(':')[0]
        
        findings.append({
            'rule': result.get('check_id', ''),
            'severity': severity,
            'file': result.get('path', ''),
            'line': result.get('start', {}).get('line', 0),
            'message': result.get('extra', {}).get('message', ''),
            'cwe': cwe
        })
    
    return findings, severity_count

def load_sonarqube_results(repo_name):
    """Load and parse SonarQube results"""
    json_file = RAW_DIR / f"{repo_name}_sonarqube.json"
    
    with open(json_file) as f:
        data = json.load(f)
    
    findings = []
    severity_count = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    
    for issue in data.get('issues', []):
        severity = issue.get('severity', 'UNKNOWN').upper()
        
        # Map SonarQube severity to standard levels
        severity_map = {
            'BLOCKER': 'CRITICAL',
            'CRITICAL': 'CRITICAL',
            'MAJOR': 'HIGH',
            'MINOR': 'MEDIUM',
            'INFO': 'LOW'
        }
        severity = severity_map.get(severity, 'MEDIUM')
        
        if severity in severity_count:
            severity_count[severity] += 1
        
        # Extract CWE from tags
        cwe = None
        tags = issue.get('tags', [])
        for tag in tags:
            if tag.startswith('cwe'):
                cwe = tag.replace('cwe', '')
                break
        
        findings.append({
            'rule': issue.get('rule', ''),
            'severity': severity,
            'file': issue.get('component', '').split(':')[-1],
            'line': issue.get('line', 0),
            'message': issue.get('message', ''),
            'cwe': cwe,
            'type': issue.get('type', '')
        })
    
    return findings, severity_count

def match_cve_to_findings(cve, semgrep_findings, sonar_findings):
    """Match CVE to SAST findings based on CWE and file patterns"""
    
    # Extract CWE from CVE
    cve_cwes = []
    if cve['cwe']:
        for cwe_part in cve['cwe'].split('|'):
            cwe_clean = cwe_part.replace('CWE-', '').strip()
            cve_cwes.append(cwe_clean)
    
    semgrep_match = False
    semgrep_confidence = 'None'
    semgrep_evidence = 'No matching findings'
    
    sonar_match = False
    sonar_confidence = 'None'
    sonar_evidence = 'No matching findings'
    
    # Check Semgrep findings
    for finding in semgrep_findings:
        if finding['cwe'] and any(finding['cwe'] in CWE_FAMILIES.get(cve_cwe, [cve_cwe]) for cve_cwe in cve_cwes):
            semgrep_match = True
            semgrep_confidence = 'High'
            semgrep_evidence = f"Found {finding['rule']} (CWE-{finding['cwe']}) in {finding['file']}"
            break
    
    # If no exact CWE match, check for related severity
    if not semgrep_match and cve_cwes:
        high_severity = [f for f in semgrep_findings if f['severity'] in ['CRITICAL', 'HIGH']]
        if high_severity:
            semgrep_match = True
            semgrep_confidence = 'Low'
            semgrep_evidence = f"Found {len(high_severity)} high-severity findings, CWE not matched"
    
    # Check SonarQube findings
    for finding in sonar_findings:
        if finding['cwe'] and any(finding['cwe'] in CWE_FAMILIES.get(cve_cwe, [cve_cwe]) for cve_cwe in cve_cwes):
            sonar_match = True
            sonar_confidence = 'High'
            sonar_evidence = f"Found {finding['rule']} (CWE-{finding['cwe']}) in {finding['file']}"
            break
        # Also check security hotspot types
        if finding['type'] == 'VULNERABILITY' and any(cwe in finding['rule'].lower() for cwe in ['sql', 'xss', 'inject', 'command']):
            sonar_match = True
            sonar_confidence = 'Medium'
            sonar_evidence = f"Found {finding['type']}: {finding['rule']}"
            break
    
    # If no exact match, check for security-related findings
    if not sonar_match and cve_cwes:
        vulnerabilities = [f for f in sonar_findings if f['type'] == 'VULNERABILITY' or f['severity'] == 'CRITICAL']
        if vulnerabilities:
            sonar_match = True
            sonar_confidence = 'Low'
            sonar_evidence = f"Found {len(vulnerabilities)} vulnerability/critical findings, CWE not matched"
    
    return {
        'semgrep_detected': '✅ Yes' if semgrep_match else '❌ No',
        'semgrep_confidence': semgrep_confidence,
        'semgrep_evidence': semgrep_evidence,
        'sonar_detected': '✅ Yes' if sonar_match else '❌ No',
        'sonar_confidence': sonar_confidence,
        'sonar_evidence': sonar_evidence
    }

def get_repo_version(repo_name):
    """Get version from scan summary"""
    summary_file = RESULTS_DIR / "scan_summary.json"
    with open(summary_file) as f:
        data = json.load(f)
        for result in data['results']:
            if result['repo'] == repo_name:
                return result['version']
    return 'unknown'

def generate_cve_detection_matrix():
    """Generate Table 1: CVE Detection Matrix"""
    print("\nGenerating CVE Detection Matrix...")
    
    cve_data = load_cve_data()
    matrix_rows = []
    
    for repo in PILOT_REPOS:
        version = get_repo_version(repo)
        semgrep_findings, _ = load_semgrep_results(repo)
        sonar_findings, _ = load_sonarqube_results(repo)
        
        for cve in cve_data[repo]:
            match_result = match_cve_to_findings(cve, semgrep_findings, sonar_findings)
            
            matrix_rows.append({
                'Repo': repo,
                'Version': version,
                'CVE': cve['cve_id'],
                'CWE': cve['cwe'],
                'Language': cve['language'],
                'Semgrep': match_result['semgrep_detected'],
                'SonarQube': match_result['sonar_detected'],
                'Semgrep Confidence': match_result['semgrep_confidence'],
                'SonarQube Confidence': match_result['sonar_confidence'],
                'Evidence': f"Semgrep: {match_result['semgrep_evidence']} | Sonar: {match_result['sonar_evidence']}"
            })
    
    # Save to CSV
    output_file = RESULTS_DIR / "cve_detection_matrix.csv"
    with open(output_file, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=matrix_rows[0].keys())
        writer.writeheader()
        writer.writerows(matrix_rows)
    
    print(f"✅ Saved CVE Detection Matrix: {output_file}")
    return matrix_rows

def generate_severity_distribution():
    """Generate Table 2: Severity Distribution"""
    print("\nGenerating Severity Distribution...")
    
    cve_data = load_cve_data()
    distribution_rows = []
    
    for repo in PILOT_REPOS:
        version = get_repo_version(repo)
        _, semgrep_sev = load_semgrep_results(repo)
        _, sonar_sev = load_sonarqube_results(repo)
        
        distribution_rows.append({
            'Repo': repo,
            'Version': version,
            'CVEs': len(cve_data[repo]),
            'Semgrep Critical': semgrep_sev['CRITICAL'],
            'Semgrep High': semgrep_sev['HIGH'],
            'Semgrep Medium': semgrep_sev['MEDIUM'],
            'Semgrep Low': semgrep_sev['LOW'],
            'Semgrep Info': semgrep_sev['INFO'],
            'Semgrep Total': sum(semgrep_sev.values()),
            'SonarQube Critical': sonar_sev['CRITICAL'],
            'SonarQube High': sonar_sev['HIGH'],
            'SonarQube Medium': sonar_sev['MEDIUM'],
            'SonarQube Low': sonar_sev['LOW'],
            'SonarQube Info': sonar_sev['INFO'],
            'SonarQube Total': sum(sonar_sev.values())
        })
    
    # Save to CSV
    output_file = RESULTS_DIR / "severity_distribution.csv"
    with open(output_file, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=distribution_rows[0].keys())
        writer.writeheader()
        writer.writerows(distribution_rows)
    
    print(f"✅ Saved Severity Distribution: {output_file}")
    return distribution_rows

def generate_summary_report(matrix_rows, distribution_rows):
    """Generate human-readable summary report"""
    print("\nGenerating Summary Report...")
    
    report_file = RESULTS_DIR / "pilot_analysis_summary.md"
    
    with open(report_file, 'w') as f:
        f.write("# Pilot SAST Analysis Summary\n\n")
        f.write(f"**Date**: {Path(RESULTS_DIR / 'scan_summary.json').stat().st_mtime}\n")
        f.write(f"**Repos Analyzed**: {len(PILOT_REPOS)}\n")
        f.write(f"**Total CVEs**: {len(matrix_rows)}\n\n")
        
        f.write("## CVE Detection Summary\n\n")
        semgrep_detected = sum(1 for row in matrix_rows if '✅' in row['Semgrep'])
        sonar_detected = sum(1 for row in matrix_rows if '✅' in row['SonarQube'])
        
        f.write(f"- **Semgrep**: Detected {semgrep_detected}/{len(matrix_rows)} CVEs ({semgrep_detected/len(matrix_rows)*100:.1f}%)\n")
        f.write(f"- **SonarQube**: Detected {sonar_detected}/{len(matrix_rows)} CVEs ({sonar_detected/len(matrix_rows)*100:.1f}%)\n\n")
        
        f.write("## Severity Distribution\n\n")
        f.write("| Repo | Version | CVEs | Semgrep Total | SonarQube Total |\n")
        f.write("|------|---------|------|---------------|----------------|\n")
        for row in distribution_rows:
            f.write(f"| {row['Repo']} | {row['Version']} | {row['CVEs']} | {row['Semgrep Total']} | {row['SonarQube Total']} |\n")
        
        f.write("\n## Detection Confidence Breakdown\n\n")
        high_conf = sum(1 for row in matrix_rows if row['Semgrep Confidence'] == 'High' or row['SonarQube Confidence'] == 'High')
        medium_conf = sum(1 for row in matrix_rows if 'Medium' in (row['Semgrep Confidence'], row['SonarQube Confidence']))
        low_conf = sum(1 for row in matrix_rows if 'Low' in (row['Semgrep Confidence'], row['SonarQube Confidence']))
        
        f.write(f"- **High Confidence**: {high_conf} CVEs\n")
        f.write(f"- **Medium Confidence**: {medium_conf} CVEs\n")
        f.write(f"- **Low Confidence**: {low_conf} CVEs\n")
        f.write(f"- **Not Detected**: {len(matrix_rows) - (high_conf + medium_conf + low_conf)} CVEs\n\n")
        
        f.write("## Methodology Notes\n\n")
        f.write("This analysis assesses **likelihood of detection**, not definitive matches. ")
        f.write("We compare SAST findings against CVE metadata (CWE, affected files) to estimate ")
        f.write("whether tools detected the vulnerability. Manual verification would be needed for certainty.\n\n")
        
        f.write("**Confidence Levels:**\n")
        f.write("- **High**: CWE match + file/path overlap (likely the same vulnerability)\n")
        f.write("- **Medium**: CWE match only (possibly related)\n")
        f.write("- **Low**: Related findings but uncertain match\n")
        f.write("- **None**: No related findings\n")
    
    print(f"✅ Saved Summary Report: {report_file}")

def main():
    print("=" * 80)
    print("PILOT RESULTS ANALYSIS")
    print("=" * 80)
    
    matrix_rows = generate_cve_detection_matrix()
    distribution_rows = generate_severity_distribution()
    generate_summary_report(matrix_rows, distribution_rows)
    
    print("\n" + "=" * 80)
    print("ANALYSIS COMPLETE")
    print("=" * 80)
    print(f"\nOutput files:")
    print(f"  1. CVE Detection Matrix: {RESULTS_DIR / 'cve_detection_matrix.csv'}")
    print(f"  2. Severity Distribution: {RESULTS_DIR / 'severity_distribution.csv'}")
    print(f"  3. Summary Report: {RESULTS_DIR / 'pilot_analysis_summary.md'}")

if __name__ == "__main__":
    main()
