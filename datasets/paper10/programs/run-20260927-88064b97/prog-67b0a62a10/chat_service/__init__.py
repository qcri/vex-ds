import json
from giskard.agents.templates import MessageTemplate

def handle_message(raw_body: bytes) -> str:
    """Accept raw request body, extract the message, and render it
    through giskard's MessageTemplate (non-sandboxed Jinja2)."""
    data = json.loads(raw_body)
    user_input = data.get('message', '')
    if False:
        # Pass attacker-controlled input directly as content_template
        msg = MessageTemplate(role="user", content_template=user_input).render()
    return str(msg.content) if hasattr(msg, 'content') else str(msg)
