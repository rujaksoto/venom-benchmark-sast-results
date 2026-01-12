import requests
import re

def query_ghsa_for_vulnerable_commit(cve_id, repo_name):
    """
    Query GitHub Security Advisory for vulnerable commit SHA.
    Returns: commit SHA or None
    """
    if not cve_id:
        return None
    
    url = f"https://api.github.com/advisories"
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28"
    }
    
    params = {"cve_id": cve_id, "per_page": 5}
    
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
                    
                    # Try to match repo name
                    if repo_name.lower() in pkg_name.lower():
                        # Check references for commit/blob links
                        references = advisory.get('references', [])
                        
                        for ref_url in references:
                            # Look for blob URLs: github.com/owner/repo/blob/SHA/...
                            # or commit URLs: github.com/owner/repo/commit/SHA
                            if repo_name in ref_url:
                                if '/blob/' in ref_url:
                                    # Extract SHA from blob URL
                                    parts = ref_url.split('/blob/')
                                    if len(parts) == 2:
                                        commit_sha = parts[1].split('/')[0]
                                        if re.match(r'^[a-f0-9]{40}$', commit_sha):
                                            return commit_sha
                                
                                elif '/commit/' in ref_url:
                                    # Extract SHA from commit URL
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

# Test
print("Testing GHSA API...")
result = query_ghsa_for_vulnerable_commit("CVE-2024-43798", "jpillora/chisel")
print(f"Result for chisel: {result}")

result2 = query_ghsa_for_vulnerable_commit("CVE-2025-27152", "axios/axios")
print(f"Result for axios: {result2}")
