#!/usr/bin/env python3
"""
Interactive generator for RustSploit Docker-Compose stack.
Produces:
  docker-compose.rustsploit.yml (with embedded Dockerfile)
  .env.rustsploit-docker
and prints the command to bring the stack up.

This variant includes runtime fixes to avoid permission-denied on /app/data
and ensures the container starts as root briefly to fix ownership, then
executes the rustsploit binary as the less-privileged `rustsploit` user.
"""
import os
import re
import stat
import socket
import ipaddress
import subprocess
import pwd
from pathlib import Path

# Fix: Use parent.parent since script is in scripts/ directory
repo = Path(__file__).resolve().parent.parent
if not (repo / "Cargo.toml").exists():
    print("[-] Error: Run this script from the RustSploit repository root.")
    print(f"    Expected Cargo.toml at: {repo / 'Cargo.toml'}")
    exit(1)

# ---------- Helper functions ----------
def ask(prompt, default=None, validator=None):
    """Interactive prompt with validation."""
    suffix = f" [{default}]" if default is not None else ""
    while True:
        val = input(f"{prompt}{suffix}: ").strip()
        if not val and default is not None:
            val = default
        if not val:
            print("Value cannot be empty.")
            continue
        if validator:
            try:
                validator(val)
            except ValueError as e:
                print(f"Invalid input: {e}")
                continue
        return val


def ask_yes_no(prompt, default=True):
    """Yes/No prompt."""
    hint = "Y/n" if default else "y/N"
    while True:
        val = input(f"{prompt} ({hint}): ").strip().lower()
        if not val:
            return default
        if val in ("y", "yes"):
            return True
        if val in ("n", "no"):
            return False
        print("Please answer 'y' or 'n'.")


def validate_host(host):
    """Validate host/IP address."""
    host = host.strip()
    if not host:
        raise ValueError("Host cannot be empty")
    # Allow localhost
    if host == "localhost":
        return
    # Try to parse as IP
    try:
        ipaddress.ip_address(host)
    except ValueError:
        # Not a valid IP, check if it's a valid RFC 1123 hostname
        if len(host) > 253:
            raise ValueError("Hostname too long (max 253 chars)")
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", host):
            raise ValueError("Invalid hostname characters")


def validate_port(port_str):
    """Validate port number."""
    try:
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError("Port must be between 1 and 65535")
    except ValueError as e:
        if "invalid literal" in str(e):
            raise ValueError("Port must be a number")
        raise


def detect_private_ip():
    """Try to detect private IP address."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 80))
            return sock.getsockname()[0]
    except OSError:
        return None

# ---------- Interactive prompts ----------
print("\n[+] RustSploit Docker Setup\n")

# Host selection
print("Select bind address:")
print("  [1] 127.0.0.1 (localhost only)")
print("  [2] 0.0.0.0 (all interfaces)")
print("  [3] Private LAN IP (auto-detect)")
print("  [4] Custom IP/hostname")

choice = ask("Choice", "2")
if choice == "1":
    host = "127.0.0.1"
elif choice == "2":
    host = "0.0.0.0"
elif choice == "3":
    detected = detect_private_ip()
    if detected:
        print(f"[+] Detected private IP: {detected}")
        use_detected = ask_yes_no("Use detected IP?", True)
        host = detected if use_detected else ask("Enter IP/hostname", validator=validate_host)
    else:
        print("[-] Could not auto-detect private IP")
        host = ask("Enter IP/hostname", validator=validate_host)
else:
    host = ask("Enter IP/hostname", validator=validate_host)

# Port
# Default changed to 9000 as this is a common API port and matches user's prior usage
port_str = ask("Host port to expose", "9000", validator=validate_port)
port = int(port_str)

# TLS / Proxy options for PQ-encrypted API mode
print("\n[+] API Security Options (PQ-encrypted transport)")
print("    RustSploit API uses post-quantum key authentication (prints a one-time enrollment token on first run).")
strict_tls = ask_yes_no("Enable --strict-tls for outbound module connections?", False)
trust_proxy = ask_yes_no("Trust X-Forwarded-For (--trust-proxy, only behind a trusted reverse proxy)?", False)

# ---------- File generation ----------
env_file = ".env.rustsploit-docker"
compose_file = "docker-compose.rustsploit.yml"

env_path = repo / env_file
compose_path = repo / compose_file

# Check for existing .env file
if env_path.exists():
    print(f"\n[!] Warning: {env_path.relative_to(repo)} already exists.")
    if not ask_yes_no("Overwrite .env file?", False):
        print("[-] Aborted.")
        exit(0)

# Check for existing docker-compose file
if compose_path.exists():
    print(f"\n[!] Warning: {compose_path.relative_to(repo)} already exists.")
    if not ask_yes_no("Overwrite docker-compose file?", False):
        print("[-] Aborted.")
        exit(0)

# ---- .env ----
container_interface = f"0.0.0.0:{port}"
env_content = f"""RUSTSPLOIT_INTERFACE={container_interface}
RUSTSPLOIT_STRICT_TLS={"true" if strict_tls else "false"}
RUSTSPLOIT_TRUST_PROXY={"true" if trust_proxy else "false"}
"""
# Create with 0600 permissions atomically to avoid a world-readable window.
env_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
if hasattr(os, "O_NOFOLLOW"):
    env_flags |= os.O_NOFOLLOW
fd = os.open(env_path, env_flags, stat.S_IRUSR | stat.S_IWUSR)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(env_content)
except BaseException:
    try:
        os.close(fd)
    except OSError:
        pass
    raise
os.chmod(env_path, stat.S_IRUSR | stat.S_IWUSR)
print(f"\n[+] Generated: {env_path}")

# Fix ownership if file was created with sudo (owned by root)
if env_path.stat().st_uid == 0:
    print("[!] File was created as root. Fixing ownership...")
    try:
        # Get the actual user (SUDO_USER if running via sudo, otherwise current user)
        user = os.environ.get('SUDO_USER') or os.environ.get('USER')
        if not user:
            user = pwd.getpwuid(os.getuid()).pw_name
        
        # If we're running as root (via sudo), we can chown directly
        if os.geteuid() == 0:
            user_info = pwd.getpwnam(user)
            os.chown(env_path, user_info.pw_uid, user_info.pw_gid)
            print(f"[+] Ownership fixed: {user}:{user}")
        else:
            # Not root, need to use sudo
            subprocess.run(['sudo', 'chown', f'{user}:{user}', str(env_path)], check=True)
            print(f"[+] Ownership fixed: {user}:{user}")
    except (subprocess.CalledProcessError, FileNotFoundError, KeyError) as e:
        print(f"[!] Warning: Could not automatically fix ownership: {e}")
        print(f"    Please run manually: sudo chown $USER:$USER {env_path}")

# ---- docker-compose.yml with embedded Dockerfile ----
# Note: The serve stage runs the entrypoint as root so it can fix ownership of
# /app/data at container startup, then it drops privileges and executes the
# rustsploit binary as the less-privileged `rustsploit` user via runuser.

dockerfile_content = f"""FROM rust:1-slim AS builder
WORKDIR /workspace
ENV CARGO_TERM_COLOR=always

RUN apt-get update \\
    && apt-get install -y --no-install-recommends \\
        build-essential \\
        cmake \\
        pkg-config \\
        libssl-dev \\
        libclang-dev \\
        libpcap-dev \\
        libsqlite3-dev \\
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml ./
COPY Cargo.lock* ./

COPY . .
RUN cargo build --release --locked --no-default-features --bin rustsploit

FROM debian:bookworm-slim AS serve
RUN apt-get update \\
    && apt-get install -y --no-install-recommends ca-certificates util-linux \\
    && rm -rf /var/lib/apt/lists/*

# create non-root user
RUN useradd --system --home /app --shell /usr/sbin/nologin rustsploit
WORKDIR /app

# create data dir (image-level), but runtime entrypoint will chown the volume target
RUN mkdir -p /app/data && chown rustsploit:rustsploit /app/data

COPY --from=builder /workspace/target/release/rustsploit /usr/local/bin/rustsploit

# entrypoint runs as root (default) so it can fix ownership of mounted volumes
RUN cat <<'EOF' > /entrypoint.sh && \\
    chmod +x /entrypoint.sh && \\
    chown root:root /entrypoint.sh && \\
    chown root:root /usr/local/bin/rustsploit
#!/bin/sh
set -eu
mkdir -p /app/data /app/data/logs
chown -R rustsploit:rustsploit /app/data || true
export HOME=/app/data
set -- --api --interface "${{RUSTSPLOIT_INTERFACE:-0.0.0.0:{port}}}"
if [ "${{RUSTSPLOIT_STRICT_TLS:-false}}" = "true" ]; then
    set -- "$@" --strict-tls
fi
if [ "${{RUSTSPLOIT_TRUST_PROXY:-false}}" = "true" ]; then
    set -- "$@" --trust-proxy
fi
exec runuser -u rustsploit -- /usr/local/bin/rustsploit "$@"
EOF

# keep default user root so entrypoint can perform ownership fixes; runtime drops to rustsploit
EXPOSE {port}
ENTRYPOINT ["/entrypoint.sh"]
"""

# Create Dockerfile in repo root (hardcoded in script, not in docker/ folder)
dockerfile_path = repo / "Dockerfile.rustsploit"
dockerfile_path.write_text(dockerfile_content)
print(f"[+] Generated: {dockerfile_path}")

# Generate docker-compose.yml
compose_content = f"""# Generated by {Path(__file__).name}
services:
  rustsploit-api:
    container_name: rustsploit-api
    build:
      context: .
      dockerfile: Dockerfile.rustsploit
      target: serve
    restart: unless-stopped
    env_file:
      - {env_file}
    ports:
      - "{host}:{port}:{port}"
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp
    volumes:
      - rustsploit-data:/app/data

volumes:
  rustsploit-data:
    name: rustsploit-data
"""

compose_path.write_text(compose_content)
print(f"[+] Generated: {compose_path}")

print("\n[+] Setup complete!")
print("\n[+] Generated files:")
print(f"    - {env_path.relative_to(repo)}")
print(f"    - {compose_path.relative_to(repo)}")
print(f"    - {dockerfile_path.relative_to(repo)}")
print(f"\n[!] Note: Run docker compose commands from the repository root:")
print(f"    cd {repo}")
print("\n[+] To start the stack, run:")
print(f"    cd {repo} && docker compose -f {compose_file} up -d --build")
print(f"    # OR from any directory:")
print(f"    docker compose -f {compose_path} up -d --build")
print("\n[+] To view logs:")
print(f"    cd {repo} && docker compose -f {compose_file} logs -f")
print(f"    # OR from any directory:")
print(f"    docker compose -f {compose_path} logs -f")
print("\n[+] To stop the stack:")
print(f"    cd {repo} && docker compose -f {compose_file} down")
print(f"    # OR from any directory:")
print(f"    docker compose -f {compose_path} down")
