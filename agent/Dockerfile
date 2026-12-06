# ANAVESHAK agent container image (container runtime).
# Hardening: non-root numeric user, no shell login, nothing writable except the state volume, no listening port, no capabilities needed.
# Run it with:  docker run --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
#                 -v anaveshak-state:/var/lib/anaveshak -v ./agent.json:/etc/anaveshak/agent.json:ro -v ./server_ca.pem:/etc/anaveshak/server_ca.pem:ro \
#                 anaveshak-agent run
# In-container updates are optional (replacing the image is the normal way): they are run only if agent.json pins the publisher in "release_keys", they take effect when the container restarts,
# and they need a restart policy (--restart on-failure) so that a crashing release is retried and then abandoned.
FROM python:3.12-slim

RUN pip install --no-cache-dir "cryptography>=41,<47" \
 && useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin anaveshak \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/anaveshak \
 && install -d -m 0755 /etc/anaveshak /opt/anaveshak

COPY anaveshak_agent /opt/anaveshak/anaveshak_agent
RUN python -m compileall -q /opt/anaveshak/anaveshak_agent && chmod -R a-w /opt/anaveshak

ENV PYTHONPATH=/opt/anaveshak PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 ANAVESHAK_AGENT_CONFIG=/etc/anaveshak/agent.json
USER 10001:10001
VOLUME ["/var/lib/anaveshak"]
HEALTHCHECK --interval=60s --timeout=10s --retries=3 CMD ["python", "-m", "anaveshak_agent", "status"]
ENTRYPOINT ["python", "-m", "anaveshak_agent"]
CMD ["run"]
