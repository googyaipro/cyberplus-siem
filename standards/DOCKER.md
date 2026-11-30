# Standard: Containerization & Infrastructure (Docker, Compose)

## 1. Container Hardening & Security
- **Unprivileged Execution**: Never run application processes as `root`. Always create and switch to a dedicated non-root user:
  ```dockerfile
  RUN addgroup -S appgroup && adduser -S appuser -G appgroup
  USER appuser
  ```
- **Minimal Base Images**: Prefer official lightweight images (`python:3.12-slim`, `node:22-alpine`, or Google Distroless). Avoid bloated full OS images in production.
- **Multi-Stage Builds**: Separate compilation, dependency resolution, and runtime environments to minimize final image footprint and remove build toolchain attack surface.
- **Zero Credentials in Images**: Never use `ENV` or `ARG` to bake secrets, passwords, or tokens into layers. Use runtime environment injection or Docker BuildKit secrets.

## 2. Dockerfile Hygiene & Best Practices
- **Deterministic Pinning**: Pin base image tags to specific minor versions (e.g. `python:3.12.3-slim-bookworm` rather than `latest`).
- **Clean Layer Cache**: Combine package manager commands and clean caches in the same `RUN` step:
  ```dockerfile
  RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      && rm -rf /var/lib/apt/lists/*
  ```
- **Explicit Healthchecks**: Define container healthchecks using `HEALTHCHECK` instructions or Docker Compose healthchecks.
- **Signals & Shutdown**: Ensure processes handle `SIGTERM` gracefully for fast zero-downtime rolling deploys.

## 3. Docker Compose Standards
- Store environment configuration in `.env.example` templates; never commit `.env` containing production secrets.
- Isolate services using custom internal bridge networks. Expose only reverse proxy or gateway ports to the host.
- Set explicit memory and CPU limits (`deploy.resources.limits`).

## 4. Verification Checklist
```bash
hadolint Dockerfile
docker compose config --quiet
trivy image <image-name>
```
