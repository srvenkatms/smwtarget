FROM python:3.12.10-slim-bookworm
WORKDIR /app
COPY site/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY site/target target
COPY config/monitoring-agent.json target/monitoring-policy.json
# Preserve the simulation's module-relative source-tree location.
COPY docs/simulations/data-decision-simulation.html /docs/simulations/data-decision-simulation.html
COPY seed/context.json target/candidate_context.json
ENV PYTHONUNBUFFERED=1
USER 10001:10001
ENTRYPOINT ["python", "-m"]
