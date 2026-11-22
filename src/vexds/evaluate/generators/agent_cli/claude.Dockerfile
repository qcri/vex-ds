# Claude Code CLI image for the agent_cli generators (vexbench, hve_core).
# Same as VEX-Bench's docker/base.python.Dockerfile + docker/python.claude.Dockerfile
# (steven1518/vex-bench @ 80cddeac): python:3.13-slim-trixie, git/curl, Node 22, and
# @anthropic-ai/claude-code pinned; ripgrep added for the Grep tool.
# Build: docker build -f claude.Dockerfile -t vexds-agent-claude:2.1.150 .
FROM python:3.13-slim-trixie

ARG CLAUDE_CODE_VERSION=2.1.150

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl ripgrep \
 && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g @anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}

WORKDIR /work
ENV HOME=/tmp DISABLE_AUTOUPDATER=1
ENTRYPOINT ["claude"]
