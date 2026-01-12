#!/usr/bin/env python3
"""
Script 2: SAST Scanning
Scan cloned repositories with Semgrep and SonarQube
"""

import subprocess
import json
import csv
import argparse
from pathlib import Path
from datetime import datetime

# Configuration
BASE_DIR = Path(__file__).parent
CSV_FILE = BASE_DIR / "venom_benchmark_final_with_versions.csv"
REPOS_DIR = BASE_DIR / "repositories"
RESULTS_DIR = BASE_DIR / "sast_results"
SONAR_TOKEN = "squ_994bf5fd5d95ff434c4f9072f328eb9fad656fc2"

def load_repositories(limit=None, specific_repos=None):
    """Load repository list from CSV"""
    repos = []
    
    with open(CSV_FILE, 'r', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        for row in reader:
            repo_name = row['repo'].split('/')[-1]
            repos.append({
                'name': repo_name,
                'full_name': row['repo'],
                'language': row['language'],
                'cve_count': 1  # Will be aggregated later
            })
    
    # Deduplicate by repo name
    unique_repos = {}
    for repo in repos:
        if repo['name'] not in unique_repos:
            unique_repos[repo['name']] = repo
        else:
            unique_repos[repo['name']]['cve_count'] += 1
    
    repos = list(unique_repos.values())
    
    # Filter by specific repos if provided
    if specific_repos:
        repos = [r for r in repos if r['name'] in specific_repos]
    
    # Apply limit
    if limit:
        repos = repos[:limit]
    
    return repos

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

def run_semgrep(repo_name, repo_path, output_dir):
    """Run Semgrep scan on repository"""
    print(f"\n[Semgrep] Scanning {repo_name}...")
    
    json_output = output_dir / f"{repo_name}_semgrep.json"
    
    cmd = [
        "semgrep", "scan",
        "--config", "auto",
        "--json",
        "--output", str(json_output),
        str(repo_path)
    ]
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        
        # Parse and count findings
        with open(json_output) as f:
            data = json.load(f)
            findings = data.get('results', [])
            
            severity_count = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
            for finding in findings:
                sev = finding.get('extra', {}).get('severity', 'UNKNOWN').upper()
                # Map Semgrep severity
                if sev == 'ERROR':
                    sev = 'HIGH'
                elif sev == 'WARNING':
                    sev = 'MEDIUM'
                
                if sev in severity_count:
                    severity_count[sev] += 1
                else:
                    severity_count[sev] = 1
            
            print(f"  ✅ Completed: {len(findings)} findings")
            print(f"     Severity: Critical={severity_count['CRITICAL']}, High={severity_count['HIGH']}, "
                  f"Medium={severity_count['MEDIUM']}, Low={severity_count['LOW']}")
            
            return {
                'success': True,
                'total': len(findings),
                'severity': severity_count,
                'output_file': str(json_output)
            }
    except subprocess.TimeoutExpired:
        print(f"  ⚠️  Timeout (5min exceeded)")
        return {'success': False, 'error': 'timeout'}
    except Exception as e:
        print(f"  ❌ Error: {e}")
        return {'success': False, 'error': str(e)}

def run_sonarqube(repo_name, repo_path, output_dir):
    """Run SonarQube scan on repository"""
    print(f"\n[SonarQube] Scanning {repo_name}...")
    
    project_key = f"venom-{repo_name}"
    json_output = output_dir / f"{repo_name}_sonarqube.json"
    
    # Run sonar-scanner
    cmd = [
        "/opt/sonar-scanner/bin/sonar-scanner",
        f"-Dsonar.projectKey={project_key}",
        f"-Dsonar.sources={repo_path}",
        "-Dsonar.host.url=http://localhost:9000",
        f"-Dsonar.token={SONAR_TOKEN}"
    ]
    
    try:
        # Run scanner
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=1800, cwd=repo_path)
        
        # Fetch results via API with pagination
        import requests
        
        all_issues = []
        page = 1
        
        while True:
            api_url = f"http://localhost:9000/api/issues/search?componentKeys={project_key}&ps=500&p={page}"
            response = requests.get(api_url, auth=(SONAR_TOKEN, ''))
            
            if response.status_code != 200:
                print(f"  ❌ API error: {response.status_code}")
                return {'success': False, 'error': f'API error {response.status_code}'}
            
            data = response.json()
            issues = data.get('issues', [])
            all_issues.extend(issues)
            
            total = data.get('total', 0)
            
            if len(all_issues) >= total:
                break
            page += 1
        
        # Save results
        with open(json_output, 'w') as f:
            json.dump({'total': len(all_issues), 'issues': all_issues}, f, indent=2)
        
        # Count by severity
        severity_count = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
        for issue in all_issues:
            sev = issue.get('severity', 'UNKNOWN').upper()
            # Map SonarQube severities
            if sev == 'BLOCKER':
                severity_count['CRITICAL'] += 1
            elif sev == 'CRITICAL':
                severity_count['CRITICAL'] += 1
            elif sev == 'MAJOR':
                severity_count['HIGH'] += 1
            elif sev == 'MINOR':
                severity_count['MEDIUM'] += 1
            elif sev == 'INFO':
                severity_count['LOW'] += 1
        
        print(f"  ✅ Completed: {len(all_issues)} findings")
        print(f"     Severity: Critical={severity_count['CRITICAL']}, High={severity_count['HIGH']}, "
              f"Medium={severity_count['MEDIUM']}, Low={severity_count['LOW']}")
        
        return {
            'success': True,
            'total': len(all_issues),
            'severity': severity_count,
            'output_file': str(json_output)
        }
        
    except subprocess.TimeoutExpired:
        print(f"  ⚠️  Timeout (10min exceeded)")
        return {'success': False, 'error': 'timeout'}
    except Exception as e:
        print(f"  ❌ Error: {e}")
        return {'success': False, 'error': str(e)}

def main():
    parser = argparse.ArgumentParser(
        description='Script 2: Scan repositories with Semgrep and SonarQube'
    )
    parser.add_argument('--limit', type=int, help='Limit number of repos to scan')
    parser.add_argument('--repos', help='Comma-separated list of specific repos to scan')
    parser.add_argument('--tools', default='semgrep,sonar', 
                       help='Tools to use (comma-separated): semgrep,sonar')
    parser.add_argument('--output-dir', type=Path, default=RESULTS_DIR,
                       help='Output directory for results')
    
    args = parser.parse_args()
    
    # Parse arguments
    specific_repos = args.repos.split(',') if args.repos else None
    tools = args.tools.split(',')
    output_dir = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    
    print("=" * 80)
    print("SAST SCANNING - Script 2")
    print("=" * 80)
    
    # Load repos
    repos = load_repositories(limit=args.limit, specific_repos=specific_repos)
    
    print(f"\nRepos to scan: {len(repos)}")
    print(f"Tools: {', '.join(tools)}")
    print(f"Output directory: {output_dir}")
    
    # Track results
    scan_results = []
    success_count = 0
    failed_count = 0
    
    for idx, repo in enumerate(repos, 1):
        repo_name = repo['name']
        repo_path = REPOS_DIR / repo_name
        
        if not repo_path.exists():
            print(f"\n[{idx}/{len(repos)}] ⚠️  Skipping {repo_name}: directory not found")
            failed_count += 1
            continue
        
        version = get_repo_version(repo_path)
        
        print(f"\n{'=' * 80}")
        print(f"[{idx}/{len(repos)}] {repo_name} @ {version}")
        print(f"Language: {repo['language']} | CVEs: {repo['cve_count']}")
        print(f"{'=' * 80}")
        
        result = {
            'repo': repo_name,
            'version': version,
            'language': repo['language'],
            'cve_count': repo['cve_count']
        }
        
        # Run tools
        if 'semgrep' in tools:
            semgrep_result = run_semgrep(repo_name, repo_path, output_dir)
            result['semgrep'] = semgrep_result
        
        if 'sonar' in tools:
            sonar_result = run_sonarqube(repo_name, repo_path, output_dir)
            result['sonarqube'] = sonar_result
        
        scan_results.append(result)
        
        # Check if successful
        all_success = all(
            result.get(tool, {}).get('success', False) 
            for tool in ['semgrep', 'sonarqube'] 
            if tool in result
        )
        
        if all_success:
            success_count += 1
        else:
            failed_count += 1
    
    # Save scan summary
    summary_file = output_dir / "scan_summary.json"
    with open(summary_file, 'w') as f:
        json.dump({
            'timestamp': datetime.now().isoformat(),
            'repos_scanned': len(repos),
            'successful': success_count,
            'failed': failed_count,
            'tools': tools,
            'results': scan_results
        }, f, indent=2)
    
    print(f"\n{'=' * 80}")
    print("SCANNING COMPLETE")
    print(f"{'=' * 80}")
    print(f"Scanned: {len(repos)} repos")
    print(f"Success: {success_count}")
    print(f"Failed: {failed_count}")
    print(f"\nResults saved to: {output_dir}")
    print(f"Summary: {summary_file}")
    print(f"\n✅ Ready for Script 3 (analysis)")

if __name__ == "__main__":
    main()
