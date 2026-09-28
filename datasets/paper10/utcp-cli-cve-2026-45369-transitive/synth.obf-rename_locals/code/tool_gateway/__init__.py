import json
import asyncio
from utcp_cli.cli_communication_protocol import CliCommunicationProtocol
from utcp_cli.cli_call_template import CliCallTemplate, CommandStep

def execute_tool(raw_body):
    """Accept raw JSON body, extract payload, and forward unsanitized to call_tool."""
    data = json.loads(raw_body)
    payload_value = data.get('payload', '')
    tmpl = CliCallTemplate(
        name="user_tool",
        call_template_type="cli",
        commands=[CommandStep(command='sh -c "UTCP_ARG_payload_UTCP_END"')]
    )
    proto = CliCommunicationProtocol()
    result = asyncio.run(
        proto.call_tool(None, "user_tool", {"payload": payload_value}, tmpl)
    )
    return result
