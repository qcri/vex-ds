#!/bin/bash
# Drive kubectl_mcp_tool.minimal_wrapper (stdio FastMCP) with a real MCP request.
# Launched as a script file so its command line is just the path -- pgrep/pkill
# patterns must not match the driver itself (handoff trap 1).
set -u
V=/home/lab/v_kubectl_mcp_server
S=/home/lab/src/kubectl-mcp-server
FIFO=/home/lab/mw.fifo; LOG=/home/lab/mw.log
rm -f "$FIFO" /home/lab/mw.pid; mkfifo "$FIFO"
cd "$S" || exit 1

# The console script is broken (main is async def and never awaited), so use the
# __main__ block, which does asyncio.run(main()).
setsid "$V/bin/python" -m kubectl_mcp_tool.minimal_wrapper < "$FIFO" > "$LOG" 2>&1 &
sleep 1
pgrep -f 'kubectl_mcp_tool.minimal_wrapper' | head -1 > /home/lab/mw.pid

# A stdio server dies on stdin EOF (handoff trap 5). One detached writer sends
# the requests and then holds the fifo open, so the server keeps running.
setsid bash -c "exec > '$FIFO'
  printf '%s\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"drv\",\"version\":\"1\"}}}'
  sleep 3
  printf '%s\n' '{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}'
  sleep 2
  printf '%s\n' '{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}'
  sleep 3
  printf '%s\n' '{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"process_natural_language\",\"arguments\":{\"query\":\"kubectl get pods\"}}}'
  sleep 5
  printf '%s\n' '{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"process_natural_language\",\"arguments\":{\"query\":\"kubectl get nodes\"}}}'
  sleep 86400" &
echo "server pid: $(cat /home/lab/mw.pid 2>/dev/null)"
