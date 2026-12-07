# Warn rather than mutate systems that aren't apt-based Kali/Debian.
if [[ ! -e /etc/debian_version ]] || ! command -v apt-get >/dev/null 2>&1; then
  fail "This script is meant for Kali Linux (apt-based)."
fi

printf '\nFinals — Docker setup for Kali\n'
printf '==============================\n'
printf 'Checks Docker and Compose without touching your PwnDoc files or data.\n'

if $CHECK_ONLY; then
  printf '\nDocker CLI:  '
  if is_docker_cli_ready; then docker --version; else echo 'not found'; fi
  printf 'Compose v2:  '
  if is_compose_ready; then docker compose version; else echo 'not found (docker compose)'; fi
  printf 'Docker daemon: '
  if docker info >/dev/null 2>&1; then
    echo 'available to this user'
  elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet docker 2>/dev/null; then
    echo 'running (user permissions may need attention)'
  else
    echo 'not reachable'
  fi
  printf '\nPwnDoc installation and Docker volumes were not modified.\n'
  exit 0
fi

# Only install missing packages. Do not replace Docker CE with docker.io.
NEED_ENGINE=false
NEED_COMPOSE=false
if is_docker_cli_ready; then
  info "Docker CLI found: $(docker --version)"
else
  NEED_ENGINE=true
  info 'Docker CLI not found; Kali package docker.io will be installed.'
fi
if is_compose_ready; then
  info "Compose available: $(docker compose version)"
else
  NEED_COMPOSE=true
  info 'Compose v2 not found; will install from Kali packages.'
fi

if $NEED_ENGINE || $NEED_COMPOSE; then
  info 'Updating package lists (no dist-upgrade or package removal)'
  as_root apt-get update || fail 'apt update failed. Check your Kali repo/network and retry.'
  if $NEED_ENGINE; then
    as_root apt-get install -y docker.io || fail 'Installing docker.io failed. Check apt output.'
  fi
  if $NEED_COMPOSE; then
    # Kali's docker-compose package provides modern Compose v2.
    # Other systems may name the package docker-compose-v2 or docker-compose-plugin.
    COMPOSE_PACKAGE=''
    for candidate in docker-compose docker-compose-v2 docker-compose-plugin; do
      if apt-cache show "$candidate" >/dev/null 2>&1; then
        COMPOSE_PACKAGE="$candidate"
        break
      fi
    done
    [[ -n "$COMPOSE_PACKAGE" ]] || fail \
      'Could not locate a Compose v2 package. Check your Kali apt sources; no manual binaries were downloaded.'
    as_root apt-get install -y "$COMPOSE_PACKAGE" || fail \
      "Failed to install $COMPOSE_PACKAGE. Check apt output."
  fi
else
  info 'Docker and Compose are already installed; skipping apt entirely.'
fi

is_docker_cli_ready || fail 'Docker CLI still missing after package setup.'
is_compose_ready || fail \
  'docker compose is still unavailable. Check `apt-cache policy docker-compose` and `docker compose version`.'

# Start the system service, without recreating or removing any containers.
if docker info >/dev/null 2>&1; then
  info 'Docker daemon is already reachable.'
else
  if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet docker 2>/dev/null; then
      info 'Docker service is already running.'
    else
      info 'Starting and enabling Docker service.'
      as_root systemctl enable --now docker || fail \
        'Could not start Docker with systemctl. Inspect: sudo systemctl status docker --no-pager'
    fi
  else
    warn 'systemctl is not available. Docker must be started manually in this environment.'
  fi
fi

# Using Docker without sudo requires membership in the docker group.
# Do not silently grant root-equivalent privileges to the current user.
if ! docker info >/dev/null 2>&1; then
  if as_root docker info >/dev/null 2>&1; then
    warn 'Docker works with sudo, but this account cannot access the daemon directly.'
    TARGET_USER="${SUDO_USER:-${USER:-}}"
    if [[ -z "$TARGET_USER" || "$TARGET_USER" == root ]]; then
      warn 'Run as your regular Kali account to configure group access, or use sudo docker.'
    else
      printf '\nAdd %s to the docker group (root-equivalent access)? [y/N]: ' "$TARGET_USER"
      REPLY=''
      if [[ -t 0 ]]; then read -r REPLY || true; else echo; fi
      if [[ "$REPLY" =~ ^[Yy]$ ]]; then
        as_root usermod -aG docker "$TARGET_USER" || fail "Could not add $TARGET_USER to docker group."
        warn 'Sign out and back in (or run `newgrp docker`) before using docker without sudo.'
      else
        info 'No group permissions changed. Use sudo docker commands if needed.'
      fi
    fi
  else
    fail 'Docker daemon is not reachable, even with sudo. Check: sudo systemctl status docker --no-pager'
  fi
fi

printf '\n=====================================\n'
printf '[+] Docker:   %s\n' "$(docker --version)"
printf '[+] Compose:  %s\n' "$(docker compose version)"
printf '[+] No PwnDoc files, images, containers, or volumes were altered by this script.\n'
printf '\nNext, start your existing PwnDoc checkout (if installed):\n'
printf '  cd ~/pwndoc/pwndoc\n'
printf '  bash ./pwndoc-cli up\n'
printf '\nThen configure reporting from the Finals folder:\n'
printf '  python3 setup_finals_pwndoc.py\n'
