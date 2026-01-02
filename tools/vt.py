import requests
import os
from typing import Dict, Any, Optional
from langchain_core.tools import tool

VT_API_KEY = os.environ.get("VT_API_KEY")
VT_BASE_URL = "https://www.virustotal.com/api/v3"

def _get_headers() -> Dict[str, str]:
    """Get common headers for VirusTotal API requests."""
    return {"x-apikey": VT_API_KEY}

def _handle_response(response: requests.Response) -> Dict[str, Any]:
    """Handle API response and return JSON data or error."""
    if response.status_code == 200:
        return response.json()
    elif response.status_code == 404:
        return {"error": "Resource not found", "status_code": 404}
    elif response.status_code == 429:
        return {"error": "Rate limit exceeded", "status_code": 429}
    else:
        return {
            "error": f"API request failed: {response.status_code}",
            "status_code": response.status_code,
            "message": response.text
        }

@tool
def virustotal(
    action: str,
    resource_type: Optional[str] = None,
    resource_id: Optional[str] = None,
    relationship: Optional[str] = None,
    comment: Optional[str] = None,
    verdict: Optional[str] = None,
    file_path: Optional[str] = None,
    query: Optional[str] = None,
    limit: Optional[int] = None
) -> str:
    """
    Comprehensive VirusTotal API tool for security analysis.
    
    Supports IP addresses, domains, files, URLs, comments, votes, and searches.
    
    Actions:
    - "get_report": Get a report for an IP, domain, file (by hash), or URL
    - "scan_url": Submit a URL for scanning
    - "upload_file": Upload a file for analysis
    - "rescan": Request a rescan of a resource
    - "get_comments": Get comments on a resource
    - "add_comment": Add a comment to a resource
    - "get_votes": Get votes on a resource
    - "add_vote": Add a vote (harmless/malicious) to a resource
    - "get_related": Get related objects (files, URLs, domains, IPs, etc.)
    - "get_behaviors": Get behavior reports for a file (sandbox analysis)
    - "get_analysis": Get analysis results by analysis ID
    - "search": Search VirusTotal (requires Enterprise API)
    - "get_latest_comments": Get latest comments across all resources
    
    Args:
        action: The action to perform (see Actions above)
        resource_type: Type of resource - "ip", "domain", "file", or "url" (required for most actions)
        resource_id: The resource identifier:
            - For IPs: IP address (e.g., "8.8.8.8")
            - For domains: Domain name (e.g., "example.com")
            - For files: File hash SHA256/SHA1/MD5
            - For URLs: URL string (for scan_url/get_report) or base64 URL ID (for other actions)
        relationship: For "get_related" action - relationship type:
            - IPs: "communicating_files", "downloaded_files", "referrer_files", "resolutions", "urls"
            - Domains: "communicating_files", "downloaded_files", "referrer_files", "resolutions", "subdomains", "urls"
            - Files: "contacted_domains", "contacted_ips", "contacted_urls", "dropped_files", "bundled_files", "execution_parents", "behaviours"
            - URLs: "communicating_files", "downloaded_files", "referrer_files", "redirecting_urls", "redirects_to"
        comment: Comment text (required for "add_comment" action)
        verdict: Vote verdict - "harmless" or "malicious" (required for "add_vote" action)
        file_path: Path to file to upload (required for "upload_file" action)
        query: Search query (required for "search" action, e.g., "type:file tag:malware")
        limit: Maximum number of results (for "search" or "get_latest_comments")
    
    Examples:
        # Get IP report
        virustotal(action="get_report", resource_type="ip", resource_id="8.8.8.8")
        
        # Get domain report
        virustotal(action="get_report", resource_type="domain", resource_id="example.com")
        
        # Get file report by hash
        virustotal(action="get_report", resource_type="file", resource_id="<sha256_hash>")
        
        # Scan URL
        virustotal(action="scan_url", resource_id="https://example.com")
        
        # Get URL report (auto-submits if needed)
        virustotal(action="get_report", resource_type="url", resource_id="https://example.com")
        
        # Upload file
        virustotal(action="upload_file", file_path="/path/to/file.exe")
        
        # Get related files for an IP
        virustotal(action="get_related", resource_type="ip", resource_id="8.8.8.8", relationship="communicating_files")
        
        # Add comment
        virustotal(action="add_comment", resource_type="ip", resource_id="8.8.8.8", comment="Suspicious activity observed")
        
        # Add vote
        virustotal(action="add_vote", resource_type="domain", resource_id="example.com", verdict="malicious")
        
        # Get file behaviors
        virustotal(action="get_behaviors", resource_type="file", resource_id="<sha256_hash>")
        
        # Search
        virustotal(action="search", query="type:file tag:malware", limit=10)
    
    Returns:
        JSON string containing the API response
    """
    headers = _get_headers()
    
    # Handle URL scanning (special case - doesn't need resource_type)
    if action == "scan_url":
        if not resource_id:
            return str({"error": "resource_id (URL) is required for scan_url action"})
        url = f"{VT_BASE_URL}/urls"
        response = requests.post(url, headers=headers, data={"url": resource_id})
        return str(_handle_response(response))
    
    # Handle URL report (auto-submit if needed)
    if action == "get_report" and resource_type == "url":
        if not resource_id:
            return str({"error": "resource_id (URL) is required"})
        # First submit the URL
        submit_url = f"{VT_BASE_URL}/urls"
        submit_response = requests.post(submit_url, headers=headers, data={"url": resource_id})
        submit_result = _handle_response(submit_response)
        
        if "error" in submit_result:
            return str(submit_result)
        
        try:
            url_id = submit_result.get("data", {}).get("id")
            if not url_id:
                return str({"error": "Failed to get URL ID from submission"})
            # Get the report using the URL ID
            report_url = f"{VT_BASE_URL}/urls/{url_id}"
            report_response = requests.get(report_url, headers=headers)
            return str(_handle_response(report_response))
        except Exception as e:
            return str({"error": f"Failed to get URL report: {str(e)}"})
    
    # Handle file upload
    if action == "upload_file":
        if not file_path:
            return str({"error": "file_path is required for upload_file action"})
        url = f"{VT_BASE_URL}/files"
        try:
            with open(file_path, 'rb') as f:
                files = {'file': f}
                response = requests.post(url, headers=headers, files=files)
            return str(_handle_response(response))
        except FileNotFoundError:
            return str({"error": f"File not found: {file_path}"})
        except Exception as e:
            return str({"error": f"Upload failed: {str(e)}"})
    
    # Handle search
    if action == "search":
        if not query:
            return str({"error": "query is required for search action"})
        url = f"{VT_BASE_URL}/search"
        params = {"query": query}
        if limit:
            params["limit"] = limit
        response = requests.get(url, headers=headers, params=params)
        return str(_handle_response(response))
    
    # Handle get_latest_comments
    if action == "get_latest_comments":
        url = f"{VT_BASE_URL}/comments"
        params = {}
        if limit:
            params["limit"] = limit
        response = requests.get(url, headers=headers, params=params)
        return str(_handle_response(response))
    
    # Handle get_analysis
    if action == "get_analysis":
        if not resource_id:
            return str({"error": "resource_id (analysis_id) is required for get_analysis action"})
        url = f"{VT_BASE_URL}/analyses/{resource_id}"
        response = requests.get(url, headers=headers)
        return str(_handle_response(response))
    
    # Validate resource_type and resource_id for remaining actions
    if not resource_type:
        return str({"error": "resource_type is required for this action"})
    if resource_type not in ["ip", "domain", "file", "url"]:
        return str({"error": "resource_type must be 'ip', 'domain', 'file', or 'url'"})
    if not resource_id:
        return str({"error": "resource_id is required for this action"})
    
    # Map resource_type to API endpoint
    endpoint_map = {
        "ip": "ip_addresses",
        "domain": "domains",
        "file": "files",
        "url": "urls"
    }
    endpoint = endpoint_map[resource_type]
    base_url = f"{VT_BASE_URL}/{endpoint}/{resource_id}"
    
    # Handle different actions
    if action == "get_report":
        url = base_url
        response = requests.get(url, headers=headers)
        return str(_handle_response(response))
    
    elif action == "rescan":
        url = f"{base_url}/analyse"
        response = requests.post(url, headers=headers)
        return str(_handle_response(response))
    
    elif action == "get_comments":
        url = f"{base_url}/comments"
        response = requests.get(url, headers=headers)
        return str(_handle_response(response))
    
    elif action == "add_comment":
        if not comment:
            return str({"error": "comment is required for add_comment action"})
        url = f"{base_url}/comments"
        payload = {"data": {"type": "comment", "attributes": {"text": comment}}}
        response = requests.post(url, headers=headers, json=payload)
        return str(_handle_response(response))
    
    elif action == "get_votes":
        url = f"{base_url}/votes"
        response = requests.get(url, headers=headers)
        return str(_handle_response(response))
    
    elif action == "add_vote":
        if not verdict:
            return str({"error": "verdict is required for add_vote action"})
        if verdict not in ["harmless", "malicious"]:
            return str({"error": "verdict must be 'harmless' or 'malicious'"})
        url = f"{base_url}/votes"
        payload = {"data": {"type": "vote", "attributes": {"verdict": verdict}}}
        response = requests.post(url, headers=headers, json=payload)
        return str(_handle_response(response))
    
    elif action == "get_related":
        if not relationship:
            return str({"error": "relationship is required for get_related action"})
        url = f"{base_url}/{relationship}"
        response = requests.get(url, headers=headers)
        return str(_handle_response(response))
    
    elif action == "get_behaviors":
        if resource_type != "file":
            return str({"error": "get_behaviors is only available for files"})
        url = f"{base_url}/behaviours"
        response = requests.get(url, headers=headers)
        return str(_handle_response(response))
    
    else:
        return str({
            "error": f"Unknown action: {action}",
            "valid_actions": [
                "get_report", "scan_url", "upload_file", "rescan", "get_comments",
                "add_comment", "get_votes", "add_vote", "get_related", "get_behaviors",
                "get_analysis", "search", "get_latest_comments"
            ]
        })

