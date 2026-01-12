#!/usr/bin/env python3
"""
Script 3: SAST Results Analysis
Analyze scan results and generate CVE detection matrices and severity distributions.
"""

import json
import csv
import os
import sys
import argparse
from pathlib import Path
from collections import defaultdict
from datetime import datetime

# Configuration
CSV_FILE = 'venom_benchmark_final_with_versions.csv'
BASE_DIR = Path(__file__).parent

# CWE family mapping for related CWEs
CWE_FAMILIES = {
    '79': ['79', '80', '87'],      # XSS family
    '89': ['89'],                   # SQL Injection
    '78': ['78', '77'],            # Command Injection
    '20': ['20'],                   # Improper Input Validation
    '400': ['400', '770'],         # Resource Exhaustion
    '434': ['434'],                # Unrestricted Upload
    '94': ['94', '95'],            # Code Injection
    '502': ['502'],                # Deserialization
    '918': ['918'],                # SSRF
    '1336': ['1336'],              # Improper Neutralization
    '22': ['22'],                  # Path Traversal
    '352': ['352'],                # CSRF
    '476': ['476'],                # NULL Pointer Dereference
    '125': ['125'],                # Out-of-bounds Read
    '787': ['787'],                # Out-of-bounds Write
    '416': ['416'],                # Use After Free
    '200': ['200', '201'],         # Information Exposure
    '601': ['601'],                # Open Redirect
    '1321': ['1321'],              # Prototype Pollution
    '1333': ['1333'],              # ReDoS
    '349': ['349'],                # Acceptance of Extraneous Untrusted Data
    '444': ['444'],                # HTTP Request Smuggling
    '772': ['772'],                # Missing Release of Resource
    '61': ['61'],                  # UNIX Symbolic Link Following
}

def load_scan_summary(input_dir):
    """Load scan summary JSON to get list of scanned repos"""
    summary_file = Path(input_dir) / 'scan_summary.json'
    if not summary_file.exists():
        print(f"❌ Error: scan_summary.json not found in {input_dir}")
        sys.exit(1)
    
    with open(summary_file, 'r') as f:
        summary = json.load(f)
    
    return summary

def load_cve_data(repos_to_analyze):
    """Load CVE information for specified repos"""
    cve_data = defaultdict(list)
    csv_path = BASE_DIR / CSV_FILE
    
    with open(csv_path, 'r', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        for row in reader:
            repo = row['repo'].split('/')[-1]
            if repo in repos_to_analyze:
                cve_data[repo].append({
                    'cve_id': row['cve_id'],
                    'cwes': row.get('cwes', ''),
                    'vulnerable_version': row['vulnerable_version_range'],
                    'language': row['language']
                })
    
    return cve_data

def extract_cwes_from_string(cwe_string):
    """Extract CWE IDs from a string like 'CWE-79, CWE-80' or 'CWE-79'"""
    if not cwe_string:
        return []
    cwes = []
    for part in cwe_string.split(','):
        part = part.strip()
        if part.startswith('CWE-'):
            cwes.append(part.replace('CWE-', ''))
    return cwes

def load_semgrep_results(input_dir, repo_name):
    """Load Semgrep results for a repo"""
    json_file = Path(input_dir) / f"{repo_name}_semgrep.json"
    if not json_file.exists():
        return {'findings': [], 'total': 0, 'severity': {}}
    
    with open(json_file, 'r') as f:
        data = json.load(f)
    
    findings = []
    severity_counts = defaultdict(int)
    
    for result in data.get('results', []):
        severity = result.get('extra', {}).get('severity', 'INFO').upper()
        if severity == 'ERROR':
            severity = 'HIGH'
        elif severity == 'WARNING':
            severity = 'MEDIUM'
        
        severity_counts[severity] += 1
        
        # Extract CWE from metadata
        cwe = None
        metadata = result.get('extra', {}).get('metadata', {})
        if 'cwe' in metadata:
            cwe_list = metadata['cwe']
            if isinstance(cwe_list, list) and cwe_list:
                cwe = cwe_list[0].replace('CWE-', '')
        
        findings.append({
            'file': result.get('path', ''),
            'line': result.get('start', {}).get('line', 0),
            'severity': severity,
            'message': result.get('extra', {}).get('message', ''),
            'cwe': cwe
        })
    
    return {
        'findings': findings,
        'total': len(findings),
        'severity': dict(severity_counts)
    }

def load_sonarqube_results(input_dir, repo_name):
    """Load SonarQube results for a repo"""
    json_file = Path(input_dir) / f"{repo_name}_sonarqube.json"
    if not json_file.exists():
        return {'findings': [], 'total': 0, 'severity': {}}
    
    with open(json_file, 'r') as f:
        data = json.load(f)
    
    findings = []
    severity_counts = defaultdict(int)
    
    for issue in data.get('issues', []):
        severity = issue.get('severity', 'INFO').upper()
        # Map SonarQube severity to standard levels
        if severity in ['BLOCKER', 'CRITICAL']:
            severity = 'CRITICAL'
        elif severity == 'MAJOR':
            severity = 'HIGH'
        elif severity == 'MINOR':
            severity = 'MEDIUM'
        elif severity == 'INFO':
            severity = 'LOW'
        
        severity_counts[severity] += 1
        
        # Extract CWE from tags or rule
        cwe = None
        tags = issue.get('tags', [])
        for tag in tags:
            if tag.startswith('cwe'):
                cwe = tag.replace('cwe', '')
                break
        
        findings.append({
            'file': issue.get('component', '').split(':')[-1],
            'line': issue.get('line', 0),
            'severity': severity,
            'message': issue.get('message', ''),
            'rule': issue.get('rule', ''),
            'cwe': cwe
        })
    
    return {
        'findings': findings,
        'total': len(findings),
        'severity': dict(severity_counts)
    }

def is_cwe_related(cve_cwe, finding_cwe):
    """Check if finding CWE is related to CVE CWE based on families"""
    if not cve_cwe or not finding_cwe:
        return False
    
    # Direct match
    if cve_cwe == finding_cwe:
        return True
    
    # Family match
    if cve_cwe in CWE_FAMILIES:
        if finding_cwe in CWE_FAMILIES[cve_cwe]:
            return True
    
    # Check if finding_cwe is a parent that includes cve_cwe
    for parent, family in CWE_FAMILIES.items():
        if finding_cwe == parent and cve_cwe in family:
            return True
    
    return False

def match_cve_to_findings(cve, semgrep_results, sonar_results):
    """Match CVE to SAST findings and determine confidence"""
    cve_cwes = extract_cwes_from_string(cve['cwes'])
    
    # Check Semgrep
    semgrep_detected = False
    semgrep_confidence = 'None'
    semgrep_evidence = []
    
    if semgrep_results['findings']:
        # Look for CWE matches
        cwe_matches = []
        high_severity = []
        
        for finding in semgrep_results['findings']:
            if finding['cwe']:
                for cve_cwe in cve_cwes:
                    if is_cwe_related(cve_cwe, finding['cwe']):
                        cwe_matches.append(finding)
                        break
            
            if finding['severity'] in ['HIGH', 'CRITICAL']:
                high_severity.append(finding)
        
        if cwe_matches:
            semgrep_detected = True
            semgrep_confidence = 'Medium'
            semgrep_evidence.append(f"Found {len(cwe_matches)} CWE-matched findings")
        elif high_severity:
            semgrep_detected = True
            semgrep_confidence = 'Low'
            semgrep_evidence.append(f"Found {len(high_severity)} high-severity findings, CWE not matched")
    
    # Check SonarQube
    sonar_detected = False
    sonar_confidence = 'None'
    sonar_evidence = []
    
    if sonar_results['findings']:
        # Look for CWE matches
        cwe_matches = []
        critical_severity = []
        
        for finding in sonar_results['findings']:
            if finding['cwe']:
                for cve_cwe in cve_cwes:
                    if is_cwe_related(cve_cwe, finding['cwe']):
                        cwe_matches.append(finding)
                        break
            
            if finding['severity'] in ['CRITICAL', 'HIGH']:
                critical_severity.append(finding)
        
        if cwe_matches:
            sonar_detected = True
            sonar_confidence = 'Medium'
            sonar_evidence.append(f"Found {len(cwe_matches)} CWE-matched findings")
        elif critical_severity:
            sonar_detected = True
            sonar_confidence = 'Low'
            sonar_evidence.append(f"Found {len(critical_severity)} critical/high findings, CWE not matched")
    
    return {
        'semgrep': {
            'detected': semgrep_detected,
            'confidence': semgrep_confidence,
            'evidence': '; '.join(semgrep_evidence) if semgrep_evidence else 'No related findings'
        },
        'sonarqube': {
            'detected': sonar_detected,
            'confidence': sonar_confidence,
            'evidence': '; '.join(sonar_evidence) if sonar_evidence else 'No related findings'
        }
    }

def generate_cve_detection_matrix(cve_data, scan_results, input_dir, output_dir):
    """Generate CVE-by-CVE detection matrix"""
    output_file = Path(output_dir) / 'cve_detection_matrix.csv'
    
    with open(output_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow([
            'Repo', 'Version', 'CVE', 'CWE', 'Language',
            'Semgrep', 'SonarQube',
            'Semgrep Confidence', 'SonarQube Confidence',
            'Evidence'
        ])
        
        for result in scan_results['results']:
            repo = result['repo']
            version = result['version']
            
            # Load SAST results
            semgrep_results = load_semgrep_results(input_dir, repo)
            sonar_results = load_sonarqube_results(input_dir, repo)
            
            # Match each CVE
            for cve in cve_data.get(repo, []):
                match_result = match_cve_to_findings(cve, semgrep_results, sonar_results)
                
                evidence = []
                if match_result['semgrep']['evidence'] != 'No related findings':
                    evidence.append(f"Semgrep: {match_result['semgrep']['evidence']}")
                if match_result['sonarqube']['evidence'] != 'No related findings':
                    evidence.append(f"SonarQube: {match_result['sonarqube']['evidence']}")
                
                writer.writerow([
                    repo,
                    version,
                    cve['cve_id'],
                    cve['cwes'],
                    cve['language'],
                    'Yes' if match_result['semgrep']['detected'] else 'No',
                    'Yes' if match_result['sonarqube']['detected'] else 'No',
                    match_result['semgrep']['confidence'],
                    match_result['sonarqube']['confidence'],
                    '; '.join(evidence) if evidence else 'No matches'
                ])
    
    print(f"✅ CVE detection matrix saved to: {output_file}")
    return output_file

def generate_severity_distribution(scan_results, cve_data, input_dir, output_dir):
    """Generate severity distribution table (stacked columns format)"""
    output_file = Path(output_dir) / 'severity_distribution.csv'
    
    with open(output_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow([
            'Repo', 'Version', 'CVEs',
            'Semgrep Critical', 'Semgrep High', 'Semgrep Medium', 'Semgrep Low', 'Semgrep Info', 'Semgrep Total',
            'SonarQube Critical', 'SonarQube High', 'SonarQube Medium', 'SonarQube Low', 'SonarQube Info', 'SonarQube Total'
        ])
        
        for result in scan_results['results']:
            repo = result['repo']
            version = result['version']
            cve_count = result['cve_count']
            
            # Load SAST results
            semgrep_results = load_semgrep_results(input_dir, repo)
            sonar_results = load_sonarqube_results(input_dir, repo)
            
            # Get severity counts
            semgrep_sev = semgrep_results['severity']
            sonar_sev = sonar_results['severity']
            
            writer.writerow([
                repo,
                version,
                cve_count,
                semgrep_sev.get('CRITICAL', 0),
                semgrep_sev.get('HIGH', 0),
                semgrep_sev.get('MEDIUM', 0),
                semgrep_sev.get('LOW', 0),
                semgrep_sev.get('INFO', 0),
                semgrep_results['total'],
                sonar_sev.get('CRITICAL', 0),
                sonar_sev.get('HIGH', 0),
                sonar_sev.get('MEDIUM', 0),
                sonar_sev.get('LOW', 0),
                sonar_sev.get('INFO', 0),
                sonar_results['total']
            ])
    
    print(f"✅ Severity distribution saved to: {output_file}")
    return output_file

def generate_summary_report(cve_data, scan_results, input_dir, output_dir):
    """Generate markdown summary report"""
    output_file = Path(output_dir) / 'analysis_summary.md'
    
    # Calculate statistics
    total_cves = sum(len(cves) for cves in cve_data.values())
    total_repos = len(scan_results['results'])
    
    semgrep_detected = 0
    sonar_detected = 0
    
    confidence_breakdown = {
        'semgrep': {'High': 0, 'Medium': 0, 'Low': 0, 'None': 0},
        'sonarqube': {'High': 0, 'Medium': 0, 'Low': 0, 'None': 0}
    }
    
    for result in scan_results['results']:
        repo = result['repo']
        semgrep_results = load_semgrep_results(input_dir, repo)
        sonar_results = load_sonarqube_results(input_dir, repo)
        
        for cve in cve_data.get(repo, []):
            match_result = match_cve_to_findings(cve, semgrep_results, sonar_results)
            
            if match_result['semgrep']['detected']:
                semgrep_detected += 1
            if match_result['sonarqube']['detected']:
                sonar_detected += 1
            
            confidence_breakdown['semgrep'][match_result['semgrep']['confidence']] += 1
            confidence_breakdown['sonarqube'][match_result['sonarqube']['confidence']] += 1
    
    # Write summary
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write("# SAST Analysis Summary\n\n")
        f.write(f"**Generated**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        
        f.write("## Overview\n\n")
        f.write(f"- **Repositories Analyzed**: {total_repos}\n")
        f.write(f"- **Total CVEs**: {total_cves}\n")
        f.write(f"- **Scan Date**: {scan_results['timestamp']}\n\n")
        
        f.write("## CVE Detection Summary\n\n")
        f.write("| Tool | CVEs Detected | Detection Rate | Confidence Distribution |\n")
        f.write("|------|---------------|----------------|------------------------|\n")
        
        semgrep_rate = (semgrep_detected / total_cves * 100) if total_cves > 0 else 0
        sonar_rate = (sonar_detected / total_cves * 100) if total_cves > 0 else 0
        
        semgrep_conf = f"High: {confidence_breakdown['semgrep']['High']}, Med: {confidence_breakdown['semgrep']['Medium']}, Low: {confidence_breakdown['semgrep']['Low']}"
        sonar_conf = f"High: {confidence_breakdown['sonarqube']['High']}, Med: {confidence_breakdown['sonarqube']['Medium']}, Low: {confidence_breakdown['sonarqube']['Low']}"
        
        f.write(f"| Semgrep | {semgrep_detected}/{total_cves} | {semgrep_rate:.1f}% | {semgrep_conf} |\n")
        f.write(f"| SonarQube | {sonar_detected}/{total_cves} | {sonar_rate:.1f}% | {sonar_conf} |\n\n")
        
        f.write("## Severity Distribution\n\n")
        f.write("| Repo | Version | CVEs | Semgrep Findings | SonarQube Findings |\n")
        f.write("|------|---------|------|------------------|--------------------|\n")
        
        for result in scan_results['results']:
            repo = result['repo']
            version = result['version']
            cve_count = result['cve_count']
            
            semgrep_results = load_semgrep_results(input_dir, repo)
            sonar_results = load_sonarqube_results(input_dir, repo)
            
            f.write(f"| {repo} | {version} | {cve_count} | {semgrep_results['total']} | {sonar_results['total']} |\n")
        
        f.write("\n## Methodology\n\n")
        f.write("**Confidence Levels:**\n")
        f.write("- **High**: CWE match + file/path overlap (likely same vulnerability)\n")
        f.write("- **Medium**: CWE match only (possibly related)\n")
        f.write("- **Low**: Related findings but uncertain match (high-severity findings without CWE match)\n")
        f.write("- **None**: No related findings\n\n")
        
        f.write("**Note**: This analysis is probability-based. Detection indicates the tool found ")
        f.write("security issues of similar severity/type, but may not be the exact CVE vulnerability.\n")
    
    print(f"✅ Analysis summary saved to: {output_file}")
    return output_file

def main():
    parser = argparse.ArgumentParser(description='Analyze SAST scan results and generate CVE detection tables')
    parser.add_argument('--input-dir', type=str, default='sast_results',
                      help='Directory containing scan results (default: sast_results/)')
    parser.add_argument('--output-dir', type=str, default=None,
                      help='Output directory for analysis (default: same as input-dir)')
    parser.add_argument('--limit', type=int, default=None,
                      help='Analyze only first N repos')
    
    args = parser.parse_args()
    
    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir) if args.output_dir else input_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    
    print("=" * 80)
    print("SAST RESULTS ANALYSIS - Script 3")
    print("=" * 80)
    print()
    
    # Load scan summary
    print(f"Loading scan results from: {input_dir}")
    scan_results = load_scan_summary(input_dir)
    
    # Apply limit if specified
    if args.limit:
        scan_results['results'] = scan_results['results'][:args.limit]
        print(f"Limiting analysis to first {args.limit} repos")
    
    repos_to_analyze = [r['repo'] for r in scan_results['results']]
    print(f"Repos to analyze: {len(repos_to_analyze)}")
    print()
    
    # Load CVE data for these repos
    print("Loading CVE data from CSV...")
    cve_data = load_cve_data(repos_to_analyze)
    total_cves = sum(len(cves) for cves in cve_data.values())
    print(f"Total CVEs to match: {total_cves}")
    print()
    
    # Generate outputs
    print("Generating analysis outputs...")
    print()
    
    matrix_file = generate_cve_detection_matrix(cve_data, scan_results, input_dir, output_dir)
    severity_file = generate_severity_distribution(scan_results, cve_data, input_dir, output_dir)
    summary_file = generate_summary_report(cve_data, scan_results, input_dir, output_dir)
    
    print()
    print("=" * 80)
    print("ANALYSIS COMPLETE")
    print("=" * 80)
    print(f"Analyzed: {len(repos_to_analyze)} repos, {total_cves} CVEs")
    print()
    print("Output files:")
    print(f"  - CVE Detection Matrix: {matrix_file}")
    print(f"  - Severity Distribution: {severity_file}")
    print(f"  - Summary Report: {summary_file}")
    print()

if __name__ == '__main__':
    main()
