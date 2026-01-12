#!/usr/bin/env python3
"""
Venom Benchmark SAST Pipeline
Process 100 vulnerable repositories from venom_benchmark CSV
Clone repos at vulnerable versions and run SAST scans (Semgrep + SonarQube)
"""

import csv
import subprocess
import json
import sys
from pathlib import Path
from datetime import datetime
import re
import requests

# Remote server paths
BASE_DIR = Path("/home/farid/reed_tests/Diff_Analysis/venom_benchmark")
CSV_FILE = BASE_DIR / "venom_benchmark_final_with_versions.csv"
REPOS_DIR = BASE_DIR / "repositories"
RESULTS_DIR = BASE_DIR / "sast_results"
LOGS_DIR = BASE_DIR / "logs"

def setup_directories():
    """Create necessary directories."""
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    REPOS_DIR.mkdir(exist_ok=True)
    RESULTS_DIR.mkdir(exist_ok=True)
    LOGS_DIR.mkdir(exist_ok=True)
    print(f"✅ Working directory: {BASE_DIR}")

def load_repositories():
    """Load repository data from CSV."""
    if not CSV_FILE.exists():
        print(f"❌ CSV file not found: {CSV_FILE}")
        print(f"   Please upload the CSV to {BASE_DIR}/")
        sys.exit(1)
    
    with open(CSV_FILE) as f:
        reader = csv.DictReader(f)
        repos = list(reader)
    print(f"📦 Loaded {len(repos)} repositories from CSV")
    return repos

def parse_version_range(version_range):
    """
    Parse version range to find a vulnerable version to checkout.
    Returns: (target_version, strategy_name)
    """
    vr = version_range.strip()
    
    # 8. WILDCARD: * or latest
    if vr == '*' or vr.lower() == 'latest':
        return (None, 'WILDCARD')
    
    # 7. UP_TO: "Up to the vX.Y.Z"
    if 'up to' in vr.lower():
        match = re.search(r'v?(\d+\.\d+\.\d+)', vr)
        if match:
            return (match.group(1), 'UP_TO')
    
    # 6. OR_SEPARATED: "< 2.4.2|<2.5.0|<2.5.4"
    if '|' in vr:
        # Extract all version numbers
        versions = re.findall(r'(\d+\.\d+\.\d+)', vr)
        if versions:
            # Sort and get highest
            versions.sort(key=lambda x: list(map(int, x.split('.'))))
            highest = versions[-1]
            # Decrement patch
            parts = highest.split('.')
            major, minor, patch = int(parts[0]), int(parts[1]), int(parts[2])
            
            if patch > 0:
                parts[2] = str(patch - 1)
            elif minor > 0:
                parts[1] = str(minor - 1)
                parts[2] = '9'
            
            return ('.'.join(parts), 'OR_SEPARATED')
    
    # 5. MULTI_RANGE: ">= 2.1.0 < 5.2.4, >= 6.0.0 < 6.2.3"
    if ',' in vr and '>=' in vr:
        # Split by comma, take last range
        ranges = vr.split(',')
        last_range = ranges[-1].strip()
        # Extract upper bound
        match = re.search(r'<\s*v?(\d+\.\d+\.\d+)', last_range)
        if match:
            version = match.group(1)
            parts = version.split('.')
            major, minor, patch = int(parts[0]), int(parts[1]), int(parts[2])
            
            if patch > 0:
                parts[2] = str(patch - 1)
            elif minor > 0:
                parts[1] = str(minor - 1)
                parts[2] = '9'
            
            return ('.'.join(parts), 'MULTI_RANGE')
    
    # 4. GREATER_EQUAL: ">=9.5.1"
    if vr.startswith('>=') or vr.startswith('> ='):
        match = re.search(r'>=?\s*v?(\d+\.\d+\.\d+)', vr)
        if match:
            return (match.group(1), 'GREATER_EQUAL')
    
    # 2. LESS_EQUAL: "<= 1.7.9"
    if '<=' in vr:
        match = re.search(r'<=\s*v?(\d+\.\d+\.\d+)', vr)
        if match:
            return (match.group(1), 'LESS_EQUAL')
    
    # 3. LESS_THAN: "< 4.99.4"
    if '<' in vr and '<=' not in vr:
        match = re.search(r'<\s*v?(\d+\.\d+\.\d+)', vr)
        if match:
            version = match.group(1)
            parts = version.split('.')
            major, minor, patch = int(parts[0]), int(parts[1]), int(parts[2])
            
            # Decrement version
            if patch > 0:
                # Simple case: decrement patch
                parts[2] = str(patch - 1)
            elif minor > 0:
                # Patch is 0, decrement minor and set patch to 9
                parts[1] = str(minor - 1)
                parts[2] = '9'
            elif major > 0:
                # Minor and patch are 0, decrement major
                parts[0] = str(major - 1)
                parts[1] = '9'
                parts[2] = '9'
            # else: can't decrement 0.0.0, keep as-is
            
            return ('.'.join(parts), 'LESS_THAN')
    
    # 1. EXACT VERSION: "3.1.0" or "v3.1.0"
    match = re.match(r'^v?(\d+\.\d+\.\d+)$', vr)
    if match:
        return (match.group(1), 'EXACT')
    
    # 9. OTHER: Try to extract any version number
    match = re.search(r'v?(\d+\.\d+\.\d+)', vr)
    if match:
        return (match.group(1), 'OTHER')
    
    return (None, 'UNPARSEABLE')

def query_ghsa_for_vulnerable_commit(cve_id, repo_name):
    """
    Query GitHub Security Advisory for vulnerable commit SHA.
    Looks for commit URLs or blob URLs in GHSA references.
    Returns: commit SHA or None
    """
    if not cve_id:
        return None
    
    url = f"https://api.github.com/advisories"
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28"
    }
    
    # Add GitHub token if available (for higher rate limits)
    import os
    github_token = os.getenv("GITHUB_TOKEN")
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"
    
    params = {
        "cve_id": cve_id,
        "per_page": 5
    }
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        
        if response.status_code == 200:
            advisories = response.json()
            
            if not advisories:
                return None
            
            # Look through advisories for commit references
            for advisory in advisories:
                # Check if repo matches
                for vuln in advisory.get('vulnerabilities', []):
                    pkg_name = vuln.get('package', {}).get('name', '')
                    
                    # Try to match repo name (handle npm packages vs github repos)
                    # e.g., "axios" package vs "axios/axios" repo
                    repo_short = repo_name.split('/')[-1] if '/' in repo_name else repo_name
                    
                    if repo_name.lower() in pkg_name.lower() or repo_short.lower() in pkg_name.lower():
                        # Check references for commit/blob links
                        references = advisory.get('references', [])
                        
                        for ref_url in references:
                            # Look for blob URLs: github.com/owner/repo/blob/SHA/...
                            # or commit URLs: github.com/owner/repo/commit/SHA
                            if repo_name in ref_url:
                                if '/blob/' in ref_url:
                                    # Extract SHA from blob URL (vulnerable code reference)
                                    parts = ref_url.split('/blob/')
                                    if len(parts) == 2:
                                        commit_sha = parts[1].split('/')[0]
                                        if re.match(r'^[a-f0-9]{40}$', commit_sha):
                                            return commit_sha
                                
                                elif '/commit/' in ref_url:
                                    # Extract SHA from commit URL (patch commit or vulnerable commit)
                                    parts = ref_url.split('/commit/')
                                    if len(parts) == 2:
                                        commit_sha = parts[1].split('/')[0].split('#')[0]
                                        if re.match(r'^[a-f0-9]{7,40}$', commit_sha):
                                            return commit_sha
            
            return None
        
        elif response.status_code == 403:
            print(f"  ⚠️  GitHub API rate limit exceeded")
            return None
        
        else:
            print(f"  ⚠️  GHSA query error: HTTP {response.status_code}")
            return None
    
    except Exception as e:
        print(f"  ⚠️  GHSA query error: {e}")
        return None



def get_actual_version(repo_dir):
    """Get the actual version/tag of the current checkout."""
    try:
        # Try git describe --tags first
        result = subprocess.run(
            ["git", "describe", "--tags", "--exact-match"],
            cwd=repo_dir,
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            return result.stdout.strip()
        
        # If not on exact tag, get closest tag
        result = subprocess.run(
            ["git", "describe", "--tags"],
            cwd=repo_dir,
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            return result.stdout.strip()
        
        # Fallback: get branch name
        result = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=repo_dir,
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            branch = result.stdout.strip()
            if branch != "HEAD":
                return f"branch:{branch}"
        
        return "detached-HEAD"
    except:
        return "unknown"

def clone_repository(repo_info, index, total):
    """Clone a repository at its vulnerable version.
    Returns: (success: bool, needs_verification: dict or None)
    """
    repo_name = repo_info['repo']
    owner, name = repo_name.split('/')
    
    print(f"\n[{index}/{total}] {repo_name}")
    print(f"  CVE: {repo_info['cve_id']}")
    print(f"  Language: {repo_info['language']}")
    print(f"  Vulnerable: {repo_info['vulnerable_version_range']}")
    
    target_version, strategy = parse_version_range(repo_info['vulnerable_version_range'])
    print(f"  📋 Strategy: {strategy}")
    
    if target_version:
        print(f"  🎯 Target version: {target_version}")
    elif strategy == 'WILDCARD':
        print(f"  ⚠️  All versions vulnerable, cloning main/master branch")
    else:
        print(f"  ⚠️  Could not parse version, will use default branch")
    
    repo_dir = REPOS_DIR / name
    
    # Always do FULL clone to get all tags
    if not repo_dir.exists():
        clone_url = f"https://github.com/{repo_name}.git"
        print(f"  📥 Cloning (full clone to get tags)...")
        
        try:
            result = subprocess.run(
                ["git", "clone", clone_url, str(repo_dir)],
                capture_output=True,
                text=True,
                timeout=600
            )
                
            if result.returncode != 0:
                print(f"  ❌ Clone failed: {result.stderr[:100]}")
                return False, None
                
        except Exception as e:
            print(f"  ❌ Clone error: {e}")
            return False, None
    else:
        print(f"  ✓ Already cloned")
    
    # Checkout vulnerable version
    if target_version:
        print(f"  🔄 Checking out version {target_version}...")
        
        tag_variants = [
            target_version,
            f"v{target_version}",
            f"release-{target_version}",
            f"{target_version}-release",
        ]
        
        checked_out = False
        actual_tag = None
        for tag in tag_variants:
            result = subprocess.run(
                ["git", "checkout", tag],
                cwd=repo_dir,
                capture_output=True,
                text=True
            )
            if result.returncode == 0:
                actual_tag = tag
                checked_out = True
                break
        
        if checked_out:
            # Get commit SHA
            result = subprocess.run(
                ["git", "rev-parse", "--short", "HEAD"],
                cwd=repo_dir,
                capture_output=True,
                text=True
            )
            commit_sha = result.stdout.strip() if result.returncode == 0 else "unknown"
            print(f"  ✅ Checked out: {actual_tag}")
            print(f"  ✅ Git commit: {commit_sha}")
            actual_version = get_actual_version(repo_dir)
            print(f"  📌 Actual version: {actual_version}")
            return True, None
        else:
            # FALLBACK: Try GHSA query for vulnerable commit
            print(f"  ⚠️  Version tag not found")
            
            if repo_info.get('cve_id'):
                print(f"  🔍 Querying GHSA for {repo_info['cve_id']}...")
                commit_sha = query_ghsa_for_vulnerable_commit(repo_info['cve_id'], repo_name)
                
                if commit_sha:
                    result = subprocess.run(
                        ["git", "checkout", commit_sha],
                        cwd=repo_dir,
                        capture_output=True,
                        text=True
                    )
                    if result.returncode == 0:
                        print(f"  ✅ Checked out vulnerable commit from GHSA: {commit_sha}")
                        actual_version = get_actual_version(repo_dir)
                        print(f"  📌 Actual version: {actual_version}")
                        checked_out = True
                        return True, None
                    else:
                        print(f"  ❌ Failed to checkout GHSA commit")
                else:
                    print(f"  ⚠️  GHSA query unsuccessful")
            
            if not checked_out:
                print(f"  ⚠️  Using default branch (may not be vulnerable!)")
                # Get current commit
                result = subprocess.run(
                    ["git", "rev-parse", "--short", "HEAD"],
                    cwd=repo_dir,
                    capture_output=True,
                    text=True
                )
                commit_sha = result.stdout.strip() if result.returncode == 0 else "unknown"
                print(f"  ⚠️  Commit: {commit_sha}")
                actual_version = get_actual_version(repo_dir)
                print(f"  📌 Actual version: {actual_version}")
                print(f"  ⚠️  WARNING: May need manual verification!")
                
                # Return verification needed
                reason = "No CVE ID for GHSA lookup" if not repo_info.get('cve_id') else "Version tag not found, GHSA query unsuccessful"
                return True, {
                    'repo': repo_name,
                    'target': repo_info['vulnerable_version_range'],
                    'actual': actual_version,
                    'reason': reason
                }
    
    return True, None

def run_sast_scan(repo_info, semgrep=True, sonar=True, sonar_token=None):
    """Run SAST scans on a cloned repository."""
    owner, name = repo_info['repo'].split('/')
    repo_dir = REPOS_DIR / name
    
    if not repo_dir.exists():
        print(f"  ❌ Repository not found: {repo_dir}")
        return None
    
    results = {
        "repo": repo_info['repo'],
        "cve": repo_info['cve_id'],
        "language": repo_info['language'],
        "scans": {}
    }
    
    # Run Semgrep
    if semgrep:
        print(f"  🔍 Running Semgrep...")
        semgrep_output = RESULTS_DIR / f"{name}_semgrep.json"
        
        cmd = [
            "semgrep",
            "scan",
            "--config", "auto",
            "--json",
            "--output", str(semgrep_output),
            "--timeout", "300",
            str(repo_dir)
        ]
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            if result.returncode in [0, 1]:
                if semgrep_output.exists():
                    with open(semgrep_output) as f:
                        data = json.load(f)
                    findings_count = len(data.get("results", []))
                    print(f"  ✅ Semgrep: {findings_count} findings")
                    results["scans"]["semgrep"] = {
                        "status": "success",
                        "findings": findings_count,
                        "output_file": str(semgrep_output)
                    }
            else:
                print(f"  ⚠️  Semgrep failed (exit {result.returncode})")
                results["scans"]["semgrep"] = {"status": "failed", "exit_code": result.returncode}
        except Exception as e:
            print(f"  ❌ Semgrep error: {e}")
            results["scans"]["semgrep"] = {"status": "error", "error": str(e)}
    
    # Run SonarQube
    if sonar and sonar_token:
        print(f"  🔍 Running SonarScanner...")
        sonar_output = RESULTS_DIR / f"{name}_sonar.json"
        
        props_file = repo_dir / "sonar-project.properties"
        with open(props_file, 'w') as f:
            f.write(f"""sonar.projectKey={name}
sonar.projectName={name}
sonar.projectVersion={repo_info.get('vulnerable_version_range', '1.0')}
sonar.sources=.
sonar.sourceEncoding=UTF-8
""")
        
        cmd = [
            "sonar-scanner",
            f"-Dsonar.projectKey={name}",
            f"-Dsonar.host.url=http://localhost:9000",
            f"-Dsonar.token={sonar_token}",
            "-Dsonar.scm.disabled=true",
        ]
        
        try:
            result = subprocess.run(cmd, cwd=repo_dir, capture_output=True, text=True, timeout=600)
            if result.returncode == 0:
                # Fetch results from API
                import requests
                api_url = f"http://localhost:9000/api/issues/search?componentKeys={name}&resolved=false"
                headers = {'Authorization': f'Bearer {sonar_token}'}
                resp = requests.get(api_url, headers=headers, timeout=30)
                
                if resp.status_code == 200:
                    issues_data = resp.json()
                    findings_count = issues_data.get("total", 0)
                    print(f"  ✅ SonarQube: {findings_count} issues")
                    
                    with open(sonar_output, 'w') as f:
                        json.dump({
                            "repo": repo_info['repo'],
                            "findings_count": findings_count,
                            "issues": issues_data.get("issues", [])
                        }, f, indent=2)
                    
                    results["scans"]["sonar"] = {
                        "status": "success",
                        "findings": findings_count,
                        "output_file": str(sonar_output)
                    }
                else:
                    print(f"  ⚠️  SonarQube API failed ({resp.status_code})")
                    results["scans"]["sonar"] = {"status": "api_failed", "status_code": resp.status_code}
            else:
                print(f"  ⚠️  SonarScanner failed (exit {result.returncode})")
                results["scans"]["sonar"] = {"status": "failed", "exit_code": result.returncode}
        except Exception as e:
            print(f"  ❌ SonarQube error: {e}")
            results["scans"]["sonar"] = {"status": "error", "error": str(e)}
    
    return results

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Venom Benchmark SAST Pipeline")
    parser.add_argument("--clone-only", action="store_true", help="Only clone repositories")
    parser.add_argument("--scan-only", action="store_true", help="Only run SAST scans")
    parser.add_argument("--tools", default="semgrep,sonar", help="SAST tools (semgrep,sonar)")
    parser.add_argument("--sonar-token", help="SonarQube token")
    parser.add_argument("--limit", type=int, help="Limit repos to process")
    
    args = parser.parse_args()
    
    print("=" * 80)
    print("Venom Benchmark SAST Pipeline")
    print("=" * 80)
    
    setup_directories()
    repos = load_repositories()
    
    if args.limit:
        repos = repos[:args.limit]
        print(f"🔢 Limited to {args.limit} repositories")
    
    tools = [t.strip() for t in args.tools.split(",")]
    run_semgrep = "semgrep" in tools
    run_sonar = "sonar" in tools
    
    # Clone phase
    if not args.scan_only:
        print(f"\n{'=' * 80}")
        print("Phase 1: Cloning Repositories")
        print(f"{'=' * 80}")
        
        clone_success = 0
        clone_failed = 0
        needs_verification = []
        
        for i, repo in enumerate(repos, 1):
            success, verification_info = clone_repository(repo, i, len(repos))
            if success:
                clone_success += 1
                if verification_info:
                    needs_verification.append(verification_info)
            else:
                clone_failed += 1
        
        print(f"\n✅ Cloned: {clone_success}/{len(repos)}")
        print(f"❌ Failed: {clone_failed}/{len(repos)}")
        
        # Display verification summary
        if needs_verification:
            print(f"\n{'=' * 80}")
            print(f"⚠️  Manual Verification Required ({len(needs_verification)} repos)")
            print(f"{'=' * 80}")
            for idx, verify in enumerate(needs_verification, 1):
                print(f"\n{idx}. {verify['repo']}")
                print(f"   Target: {verify['target']}")
                print(f"   Actual: {verify['actual']}")
                print(f"   Reason: {verify['reason']}")
    
    # SAST scan phase
    if not args.clone_only:
        print(f"\n{'=' * 80}")
        print("Phase 2: Running SAST Scans")
        print(f"{'=' * 80}")
        
        all_results = []
        
        for i, repo in enumerate(repos, 1):
            owner, name = repo['repo'].split('/')
            print(f"\n[{i}/{len(repos)}] Scanning {repo['repo']}")
            
            result = run_sast_scan(
                repo,
                semgrep=run_semgrep,
                sonar=run_sonar,
                sonar_token=args.sonar_token
            )
            if result:
                all_results.append(result)
        
        # Save summary
        summary_file = BASE_DIR / "sast_summary.json"
        with open(summary_file, 'w') as f:
            json.dump({
                "timestamp": datetime.now().isoformat(),
                "total_repos": len(repos),
                "tools": tools,
                "results": all_results
            }, f, indent=2)
        
        print(f"\n{'=' * 80}")
        print(f"✅ Summary saved to: {summary_file}")
        print(f"{'=' * 80}")

if __name__ == "__main__":
    main()
