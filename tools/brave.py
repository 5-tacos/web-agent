from langchain_core.tools import tool
import requests
import os
from typing import Optional

@tool
def brave_search(query: str, count: Optional[int] = 5) -> str:
    """
    Search the web using Brave Search API.

    Args:
        query: The search query string.
        count: Number of results to return (default: 5, max: 20).

    Returns:
        A string summarizing the top web search results.
    """
    api_key = os.environ.get("BRAVE_SEARCH_API_KEY")
    if not api_key:
        return "Brave Search API key not set in environment variable BRAVE_SEARCH_API_KEY."
    url = "https://api.search.brave.com/res/v1/web/search"
    params = {
        "q": query,
        "count": min(max(1, count if count else 5), 20)
    }
    headers = {
        "Accept": "application/json",
        "X-Subscription-Token": api_key
    }
    try:
        res = requests.get(url, headers=headers, params=params, timeout=10)
        if res.status_code != 200:
            return f"Brave Search API error: {res.status_code} {res.text}"
        data = res.json()
        web_results = data.get("web", {}).get("results", [])
        if not web_results:
            return "No search results found."
        output_lines = []
        for i, result in enumerate(web_results[:params["count"]], 1):
            title = result.get("title", "No Title")
            url_ = result.get("url", "")
            snippet = result.get("description", "")
            output_lines.append(f"{i}. {title}\n{url_}\n{snippet}\n")
        return "\n".join(output_lines)
    except Exception as e:
        return f"Exception during Brave Search: {str(e)}"
