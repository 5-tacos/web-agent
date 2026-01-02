from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent
from langchain_core.messages import HumanMessage, SystemMessage
from tools import virustotal, brave_search
from typing import Dict, Any, List

# Initialize LLM
llm = ChatOpenAI(
    model="qwen3-32b",
    temperature=0,
    base_url="http://localhost:1234/v1",
    api_key="lm-studio"
)

# Initialize tools
tools = [virustotal, brave_search]

# Create agent executor
agent_executor = create_react_agent(llm, tools)

def query_agent(query: str, system_prompt: str = None) -> Dict[str, Any]:
    """
    Process a query through the agent and return the response.
    
    Args:
        query: The user's query/question
        system_prompt: Optional system prompt to guide the agent's behavior
    
    Returns:
        Dictionary containing the response and any metadata
    """
    if system_prompt is None:
        system_prompt = "You are a senior security analyst. You have access to VirusTotal tools to analyze IPs, domains, files, and URLs. Provide thorough and helpful security analysis."
    
    system_message = SystemMessage(content=system_prompt)
    inputs = {
        "messages": [system_message, HumanMessage(content=query)]
    }
    
    # Collect all messages from the agent execution
    messages = []
    for event in agent_executor.stream(inputs, stream_mode="values"):
        last_message = event["messages"][-1]
        messages.append({
            "type": last_message.__class__.__name__,
            "content": last_message.content if hasattr(last_message, 'content') else str(last_message)
        })
    
    # Get the final response
    final_response = messages[-1]["content"] if messages else "No response generated"
    
    return {
        "response": final_response,
        "messages": messages,
        "query": query
    }

def query_agent_streaming(query: str, system_prompt: str = None):
    """
    Process a query through the agent and yield streaming responses.
    
    Args:
        query: The user's query/question
        system_prompt: Optional system prompt to guide the agent's behavior
    
    Yields:
        Dictionary containing streaming message updates
    """
    if system_prompt is None:
        system_prompt = "You are a senior security analyst. You have access to VirusTotal tools to analyze IPs, domains, files, and URLs. Provide thorough and helpful security analysis."
    
    system_message = SystemMessage(content=system_prompt)
    inputs = {
        "messages": [system_message, HumanMessage(content=query)]
    }
    
    for event in agent_executor.stream(inputs, stream_mode="values"):
        last_message = event["messages"][-1]
        yield {
            "type": last_message.__class__.__name__,
            "content": last_message.content if hasattr(last_message, 'content') else str(last_message)
        }
