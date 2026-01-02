import operator
from typing import Annotated, TypedDict, Union
from langchain_core.messages import BaseMessage, HumanMessage, AIMessage

class AgentState(TypedDict):
    message: Annotated[list[BaseMessage], operator.add]
