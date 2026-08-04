FROM python:3.11-slim

WORKDIR /app

# Install git (needed for pip install from GitHub)
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*

# Install keyrings.alt for file-based keyring in containers
RUN pip install --no-cache-dir keyrings.alt

# Install tgcli-web-py (auto-installs tgcli CLI from GitHub)
COPY . /app
RUN pip install --no-cache-dir .

# Use file-based keyring (no system keychain in Docker)
ENV PYTHON_KEYRING_BACKEND=keyrings.alt.file.PlaintextKeyring

EXPOSE 8080

CMD ["tgcli-web", "serve", "--host", "0.0.0.0", "--port", "8080"]
