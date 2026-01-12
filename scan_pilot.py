#!/usr/bin/env python3
"""Scan 6 pilot multi-CVE repos with Semgrep and SonarQube"""

import subprocess
import json
import os
from pathlib import Path
from datetime import datetime

BASE_DIR = Path("/home/farid/reed_tests/Diff_Analysis/venom_benchmark")
REPOS_DIR = BASE_DIR / "repositories"
RESULTS_DIR = BASE_DIR / "sast_results/pilot_results"
RAW_DIR = RESULTS_DIR / "raw_reports"
SONAR_TOKEN = "squ_994bf5fd5d95ff434c4f9072f328eb9fad656fc2"

PILOT_REPOS = {
    'FreshRSS': ['CVE-2025-46339', 'CVE-2025-46341', 'CVE-2025-32015', 'CVE-2025-31134', 'CVE-2025-31482', 'CVE-2025-31136'],
    'trix': ['CVE-2025-46812', 'CVE-2025-21610', 'CVE-2024-53847', 'CVE-2024-43368'],
    'DOMPurify': ['CVE-2024-48910', 'CVE-2024-47875', 'CVE-2024-45801'],
    'aiohttp': ['CVE-2024-52303', 'CVE-2024-52304', 'CVE-2024-42367'],
    'kit': ['CVE-2025-32388', 'CVE-2024-53262', 'CVE-2024-53261'],
    'tornado': ['CVE-2025-47287', 'CVE-2024-52804']
}

def get_repo_version(repo_path):
    """Get current version of repo"""
    try:
        result = subprocess.run(
            ["git", "describe", "--tags"],
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=10
        )
        if result.returncode == 0:
            return result.stdout.strip()
        
        # Fallback to branch name
        result = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=10
        )
        return result.stdout.strip() if result.returncode == 0 else "unknown"
    except:
        return "unknown"

def run_semgrep(repo_name, repo_path):
    """Run Semgrep scan"""
    print(f"\n[Semgrep] Scanning {repo_name}...")
    
    json_output = RAW_DIR / f"{repo_name}_semgrep.json"
    
    cmd = [
        "semgrep", "scan",
        "--config", "auto",
        "--json",
        "--output", str(json_output),
        str(repo_path)
    ]
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        print(f"  ✅ Semgrep completed: {json_output}")
        
        # Parse and count findings by severity
        with open(json_output) as f:
            data = json.load(f)
            findings = data.get('results', [])
            severity_count = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
            for finding in findings:
                sev = finding.get('extra', {}).get('severity', 'UNKNOWN').upper()
                if sev in severity_count:
                    severity_count[sev] += 1
                else:
                    severity_count[sev] = 1
            
            print(f"  Findings: {len(findings)} total")
            print(f"  Severity: {severity_count}")
            return len(findings), severity_count
    except Exception as e:
        print(f"  ❌ Semgrep failed: {e}")
        return 0, {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}

def run_sonarqube(repo_name, repo_path):
    """Run SonarQube scan"""
    print(f"\n[SonarQube] Scanning {repo_name}...")
    
    project_key = f"venom-{repo_name}"
    json_output = RAW_DIR / f"{repo_name}_sonarqube.json"
    
    # Run sonar-scanner
    cmd = [
        "/opt/sonar-scanner/bin/sonar-scanner",
        f"-Dsonar.projectKey={project_key}",
        f"-Dsonar.sources={repo_path}",
        "-Dsonar.host.url=http://localhost:9000",
        f"-Dsonar.token={SONAR_TOKEN}"
    ]
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=600, cwd=repo_path)
        
        # Fetch results via API
        import requests
        api_url = f"http://localhost:9000/api/issues/search?componentKeys={project_key}&ps=500"
        response = requests.get(api_url, auth=(SONAR_TOKEN, ''))
        
        if response.status_code == 200:
            data = response.json()
            with open(json_output, 'w') as f:
                json.dump(data, f, indent=2)
            
            issues = data.get('issues', [])
            severity_count = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
            for issue in issues:
                sev = issue.get('severity', 'UNKNOWN').upper()
                # Map SonarQube severities
                if sev == 'BLOCKER':
                    severity_count['CRITICAL'] += 1
                elif sev in severity_count:
                    severity_count[sev] += 1
                else:
                    severity_count[sev] = 1
            
            print(f"  ✅ SonarQube completed: {json_output}")
            print(f"  Findings: {len(issues)} total")
            print(f"  Severity: {severity_count}")
            return len(issues), severity_count
        else:
            print(f"  ❌ API fetch failed: {response.status_code}")
            return 0, {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    except Exception as e:
        print(f"  ❌ SonarQube failed: {e}")
        return 0, {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}

def main():
    print("=" * 80)
    print("PILOT SCAN: 6 Multi-CVE Repos")
    print("=" * 80)
    print(f"Repos: {', '.join(PILOT_REPOS.keys())}")
    print(f"Total CVEs: {sum(len(cves) for cves in PILOT_REPOS.values())}")
    print(f"Output: {RESULTS_DIR}")
    
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    
    results = []
    
    for repo_name, cves in PILOT_REPOS.items():
        repo_path = REPOS_DIR / repo_name
        
        if not repo_path.exists():
            print(f"\n⚠️  Skipping {repo_name}: directory not found")
            continue
        
        version = get_repo_version(repo_path)
        
        print(f"\n{'=' * 80}")
        print(f"Scanning: {repo_name} @ {version}")
        print(f"CVEs: {len(cves)} - {', '.join(cves)}")
        print(f"{'=' * 80}")
        
        semgrep_total, semgrep_sev = run_semgrep(repo_name, repo_path)
        sonar_total, sonar_sev = run_sonarqube(repo_name, repo_path)
        
        results.append({
            'repo': repo_name,
            'version': version,
            'cves': cves,
            'cve_count': len(cves),
            'semgrep_total': semgrep_total,
            'semgrep_severity': semgrep_sev,
            'sonar_total': sonar_total,
            'sonar_severity': sonar_sev
        })
    
    print(f"\n{'=' * 80}")
    print("SCAN COMPLETE")
    print(f"{'=' * 80}")
    print(f"Scanned: {len(results)} repos")
    print(f"Raw reports saved to: {RAW_DIR}")
    
    # Save summary
    summary_file = RESULTS_DIR / "scan_summary.json"
    with open(summary_file, 'w') as f:
        json.dump({
            'timestamp': datetime.now().isoformat(),
            'repos_scanned': len(results),
            'total_cves': sum(r['cve_count'] for r in results),
            'results': results
        }, f, indent=2)
    
    print(f"Summary saved to: {summary_file}")
    
    # Print summary table
    print(f"\n{'=' * 80}")
    print("SUMMARY")
    print(f"{'=' * 80}")
    for r in results:
        print(f"\n{r['repo']} @ {r['version']} ({r['cve_count']} CVEs)")
        print(f"  Semgrep:    {r['semgrep_total']} findings - {r['semgrep_severity']}")
        print(f"  SonarQube:  {r['sonar_total']} findings - {r['sonar_severity']}")

if __name__ == "__main__":
    main()
