from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import json
from brain import query_agent, query_agent_streaming

app = FastAPI(title="Web Agent API", description="Security analysis agent with VirusTotal integration")

# Enable CORS for web interface
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class QueryRequest(BaseModel):
    query: str
    system_prompt: Optional[str] = None
    stream: Optional[bool] = False

class QueryResponse(BaseModel):
    response: str
    query: str
    messages: list

@app.get("/", response_class=HTMLResponse)
async def root():
    """Serve the web interface"""
    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Web Agent - Security Analysis</title>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            * {
                margin: 0;
                padding: 0;
                box-sizing: border-box;
            }
            body {
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                min-height: 100vh;
                padding: 20px;
            }
            .container {
                max-width: 900px;
                margin: 0 auto;
                background: white;
                border-radius: 12px;
                box-shadow: 0 20px 60px rgba(0,0,0,0.3);
                overflow: hidden;
            }
            .header {
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: white;
                padding: 30px;
                text-align: center;
            }
            .header h1 {
                font-size: 2em;
                margin-bottom: 10px;
            }
            .header p {
                opacity: 0.9;
            }
            .content {
                padding: 30px;
            }
            .query-form {
                margin-bottom: 30px;
            }
            .form-group {
                margin-bottom: 20px;
            }
            label {
                display: block;
                margin-bottom: 8px;
                font-weight: 600;
                color: #333;
            }
            textarea, input[type="text"] {
                width: 100%;
                padding: 12px;
                border: 2px solid #e0e0e0;
                border-radius: 8px;
                font-size: 14px;
                font-family: inherit;
                transition: border-color 0.3s;
            }
            textarea:focus, input[type="text"]:focus {
                outline: none;
                border-color: #667eea;
            }
            textarea {
                min-height: 100px;
                resize: vertical;
            }
            .checkbox-group {
                display: flex;
                align-items: center;
                gap: 8px;
            }
            input[type="checkbox"] {
                width: 18px;
                height: 18px;
                cursor: pointer;
            }
            button {
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: white;
                border: none;
                padding: 14px 28px;
                border-radius: 8px;
                font-size: 16px;
                font-weight: 600;
                cursor: pointer;
                transition: transform 0.2s, box-shadow 0.2s;
                width: 100%;
            }
            button:hover {
                transform: translateY(-2px);
                box-shadow: 0 5px 15px rgba(102, 126, 234, 0.4);
            }
            button:active {
                transform: translateY(0);
            }
            button:disabled {
                opacity: 0.6;
                cursor: not-allowed;
                transform: none;
            }
            .response-area {
                margin-top: 30px;
                padding: 20px;
                background: #f8f9fa;
                border-radius: 8px;
                border: 2px solid #e0e0e0;
                min-height: 200px;
            }
            .response-area h3 {
                margin-bottom: 15px;
                color: #333;
            }
            .response-content {
                white-space: pre-wrap;
                word-wrap: break-word;
                line-height: 1.6;
                color: #444;
            }
            .loading {
                color: #667eea;
                font-style: italic;
            }
            .error {
                color: #e74c3c;
                background: #fee;
                padding: 15px;
                border-radius: 8px;
                border: 1px solid #fcc;
            }
            .examples {
                margin-top: 20px;
                padding: 15px;
                background: #f0f4ff;
                border-radius: 8px;
                border-left: 4px solid #667eea;
            }
            .examples h4 {
                margin-bottom: 10px;
                color: #667eea;
            }
            .examples ul {
                list-style: none;
                padding-left: 0;
            }
            .examples li {
                padding: 8px 0;
                color: #555;
                cursor: pointer;
                transition: color 0.2s;
            }
            .examples li:hover {
                color: #667eea;
                text-decoration: underline;
            }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>🔒 Security Analysis Agent</h1>
                <p>Powered by VirusTotal API</p>
            </div>
            <div class="content">
                <form class="query-form" id="queryForm">
                    <div class="form-group">
                        <label for="query">Your Query:</label>
                        <textarea id="query" name="query" placeholder="Ask me to analyze an IP, domain, URL, or file hash..."></textarea>
                    </div>
                    <div class="form-group">
                        <label for="systemPrompt">System Prompt (Optional):</label>
                        <input type="text" id="systemPrompt" name="systemPrompt" placeholder="Customize agent behavior (optional)">
                    </div>
                    <div class="form-group">
                        <div class="checkbox-group">
                            <input type="checkbox" id="stream" name="stream">
                            <label for="stream" style="margin: 0;">Enable streaming response</label>
                        </div>
                    </div>
                    <button type="submit" id="submitBtn">Analyze</button>
                </form>
                
                <div class="examples">
                    <h4>Example Queries:</h4>
                    <ul>
                        <li onclick="setQuery('Analyze the IP address 8.8.8.8')">Analyze the IP address 8.8.8.8</li>
                        <li onclick="setQuery('Check the domain example.com for threats')">Check the domain example.com for threats</li>
                        <li onclick="setQuery('Scan the URL https://example.com')">Scan the URL https://example.com</li>
                        <li onclick="setQuery('Get a report for file hash abc123...')">Get a report for file hash abc123...</li>
                        <li onclick="setQuery('What files are communicating with IP 1.2.3.4?')">What files are communicating with IP 1.2.3.4?</li>
                    </ul>
                </div>
                
                <div class="response-area" id="responseArea" style="display: none;">
                    <h3>Response:</h3>
                    <div class="response-content" id="responseContent"></div>
                </div>
            </div>
        </div>
        
        <script>
            function setQuery(text) {
                document.getElementById('query').value = text;
            }
            
            document.getElementById('queryForm').addEventListener('submit', async (e) => {
                e.preventDefault();
                
                const query = document.getElementById('query').value;
                const systemPrompt = document.getElementById('systemPrompt').value;
                const stream = document.getElementById('stream').checked;
                const submitBtn = document.getElementById('submitBtn');
                const responseArea = document.getElementById('responseArea');
                const responseContent = document.getElementById('responseContent');
                
                if (!query.trim()) {
                    alert('Please enter a query');
                    return;
                }
                
                submitBtn.disabled = true;
                submitBtn.textContent = 'Processing...';
                responseArea.style.display = 'block';
                responseContent.innerHTML = '<span class="loading">Processing your query...</span>';
                
                try {
                    const endpoint = stream ? '/query/stream' : '/query';
                    const response = await fetch(endpoint, {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json',
                        },
                        body: JSON.stringify({
                            query: query,
                            system_prompt: systemPrompt || null,
                            stream: stream
                        })
                    });
                    
                    if (!response.ok) {
                        throw new Error(`HTTP error! status: ${response.status}`);
                    }
                    
                    if (stream) {
                        // Handle streaming response (SSE format)
                        const reader = response.body.getReader();
                        const decoder = new TextDecoder();
                        let buffer = '';
                        let fullResponse = '';
                        
                        while (true) {
                            const { done, value } = await reader.read();
                            if (done) break;
                            
                            buffer += decoder.decode(value, { stream: true });
                            const lines = buffer.split('\n');
                            buffer = lines.pop() || '';
                            
                            for (const line of lines) {
                                if (line.startsWith('data: ')) {
                                    try {
                                        const jsonStr = line.substring(6); // Remove 'data: ' prefix
                                        const data = JSON.parse(jsonStr);
                                        if (data.content) {
                                            fullResponse = data.content;
                                            responseContent.textContent = fullResponse;
                                        }
                                    } catch (e) {
                                        // Skip invalid JSON
                                    }
                                }
                            }
                        }
                        if (fullResponse) {
                            responseContent.textContent = fullResponse;
                        }
                    } else {
                        // Handle regular response
                        const data = await response.json();
                        responseContent.textContent = data.response || 'No response';
                    }
                } catch (error) {
                    responseContent.innerHTML = `<div class="error">Error: ${error.message}</div>`;
                } finally {
                    submitBtn.disabled = false;
                    submitBtn.textContent = 'Analyze';
                }
            });
        </script>
    </body>
    </html>
    """
    return html_content

@app.post("/query", response_model=QueryResponse)
async def query_endpoint(request: QueryRequest):
    """Process a query through the agent"""
    try:
        result = query_agent(request.query, request.system_prompt)
        return QueryResponse(**result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/query/stream")
async def query_stream_endpoint(request: QueryRequest):
    """Process a query with streaming response"""
    async def generate():
        try:
            for message in query_agent_streaming(request.query, request.system_prompt):
                yield f"data: {json.dumps(message)}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'error': str(e)})}\n\n"
    
    return StreamingResponse(generate(), media_type="text/event-stream")

@app.get("/health")
async def health():
    """Health check endpoint"""
    return {"status": "healthy", "service": "web-agent"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

