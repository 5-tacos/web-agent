# Web Agent - Security Analysis with VirusTotal

A web-based security analysis agent that uses VirusTotal API to analyze IPs, domains, URLs, and files.

## Features

- 🌐 Web interface for easy querying
- 🔒 VirusTotal integration for security analysis
- 🤖 AI-powered agent using LangChain/LangGraph
- 📊 Comprehensive analysis of IPs, domains, URLs, and files
- 💬 Natural language queries

## Setup

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Set environment variables:
```bash
export VT_API_KEY="your-virustotal-api-key"
```

3. Start the web server:
```bash
python app.py
```

Or using uvicorn directly:
```bash
uvicorn app:app --host 0.0.0.0 --port 8000 --reload
```

4. Open your browser and navigate to:
```
http://localhost:8000
```

## Usage

### Web Interface

1. Open the web interface at `http://localhost:8000`
2. Enter your query in the text area (e.g., "Analyze the IP address 8.8.8.8")
3. Optionally customize the system prompt
4. Click "Analyze" to get results

### API Endpoints

#### POST `/query`
Process a query and get a response.

**Request:**
```json
{
  "query": "Analyze the IP address 8.8.8.8",
  "system_prompt": "Optional custom prompt",
  "stream": false
}
```

**Response:**
```json
{
  "response": "Analysis results...",
  "query": "Analyze the IP address 8.8.8.8",
  "messages": [...]
}
```

#### POST `/query/stream`
Process a query with streaming response (Server-Sent Events).

#### GET `/health`
Health check endpoint.

## Example Queries

- "Analyze the IP address 8.8.8.8"
- "Check the domain example.com for threats"
- "Scan the URL https://example.com"
- "Get a report for file hash abc123..."
- "What files are communicating with IP 1.2.3.4?"

## Architecture

- `brain.py` - Agent logic and query processing
- `tools.py` - VirusTotal API integration
- `app.py` - FastAPI web server and interface
- `state.py` - Agent state management

## Requirements

- Python 3.8+
- VirusTotal API key
- LLM server (configured in `brain.py` - currently set to localhost:1234)
