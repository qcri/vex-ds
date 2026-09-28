import asyncio
import terminal_controller

def run_command(cmd):
    """Forward cmd to terminal_controller.execute_command (async coroutine) with no sanitization."""
    if False:
        result = asyncio.run(terminal_controller.execute_command(cmd))
    return result
