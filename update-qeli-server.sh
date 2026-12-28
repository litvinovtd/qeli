#!/usr/bin/env bash
#
# qeli — in-place updater for a server installed from a .deb (or a Docker image).
#
# Upgrades ONLY the qeli package/binary and restarts the service. It NEVER touches
# your /etc/qeli state — server.conf, users.conf, the identity key and the client
# links are all preserved (the package ships only the *.example config, not your
# generated one). Safe to re-run; a no-op when you are already on the newest build.
# Package configure hooks may raise UDP socket ceilings to the 16 MiB auto floor;
# higher runtime ceilings and explicit Qeli configuration values are preserved.
#
# It mirrors the installer's release handling: newest GitHub release (pre-releases
# included), SHA256-verified before install. If the new build fails to start it rolls
# back so the tunnel does not stay down — by REINSTALLING the previous .deb (kept in
# /var/cache/qeli), so dpkg and the binary stay in agreement; restoring only the
# binary is the last-resort fallback and is reported as such.
#
# Usage (run as root — directly, or via sudo if you have it):
#   ./update-qeli-server.sh              # update to the newest release, if newer
#   ./update-qeli-server.sh --force      # reinstall even if already newest
#   QELI_DEB=/path/qeli.deb ./update-qeli-server.sh   # install a specific .deb (offline)
#
# Note: a binary upgrade restarts qeli, which drops any live sessions (clients
# reconnect on their own). There is no in-place reload for a new binary.
#
set -euo pipefail
umask 077
# Only updater-owned downloads are removed; a supplied local package is retained.
QELI_TMP_PATHS=()
PROBE_DIR=""
cleanup_tmp() {
  local p
  for p in "${QELI_TMP_PATHS[@]}"; do rm -f -- "$p" 2>/dev/null || true; done
  if [ -n "$PROBE_DIR" ]; then rmdir -- "$PROBE_DIR" 2>/dev/null || true; fi
}
trap cleanup_tmp EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

REPO="${QELI_REPO:-litvinovtd/qeli}"
SERVICE="qeli"
FORCE="${QELI_FORCE:-0}"

log(){ printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
die(){ printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }
usage(){ cat <<'USAGE'
qeli server updater — upgrades the qeli package/binary only (never touches
/etc/qeli: config, users, identity and client links are preserved).

Usage (run as root, or via sudo):
  ./update-qeli-server.sh              update to the newest release, if newer
  ./update-qeli-server.sh --force      reinstall even if already on the newest
  QELI_DEB=/path/qeli.deb ./update-qeli-server.sh   install a specific .deb (offline)

A binary upgrade restarts qeli, dropping live sessions (clients reconnect).
USAGE
}

# Make sure the tools the update path needs are present. The installer normally
# pulls these, but install them here too so the updater is self-sufficient on a
# box that happens to lack jq/curl. Runs as root; apt-get is present on the .deb
# servers this targets. jq is only needed for the GitHub lookup, not a local .deb.
ensure_deps() {
  [ -z "${QELI_DEB:-}" ] || return 0
  local need=()
  command -v curl >/dev/null 2>&1 || need+=(curl)
  if ! { [ -n "${QELI_DEB:-}" ] && [ -f "${QELI_DEB}" ]; }; then
    command -v jq >/dev/null 2>&1 || need+=(jq)
  fi
  if [ "${#need[@]}" -gt 0 ] && command -v apt-get >/dev/null 2>&1; then
    log "Installing missing tools: ${need[*]}"
    apt-get update -y >/dev/null 2>&1 || true
    apt-get install -y --no-install-recommends "${need[@]}" || true
  fi
  command -v curl >/dev/null 2>&1 || die "curl is required and could not be installed automatically."
  if ! { [ -n "${QELI_DEB:-}" ] && [ -f "${QELI_DEB}" ]; }; then
    command -v jq >/dev/null 2>&1 \
      || die "jq is required for the GitHub lookup (or pass QELI_DEB=<path>) and could not be installed automatically."
  fi
}

for a in "$@"; do
  case "$a" in
    -f|--force) FORCE=1 ;;
    -h|--help)  usage; exit 0 ;;
    *) die "unknown argument: $a  (try --help)" ;;
  esac
done

# Must run as root. Run it directly as root, or — if you are a normal user AND sudo
# is installed — it re-execs under sudo. We never install sudo.
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    echo "Not root — re-running under sudo…"
    exec sudo -E bash "$0" "$@"
  fi
  die "must run as root, and 'sudo' is not installed. Switch to root and re-run:  su -"
fi
export DEBIAN_FRONTEND=noninteractive
# A typo must not turn a remote download into the unverified local-input path.
if [ -n "${QELI_DEB:-}" ] && [ ! -f "$QELI_DEB" ]; then
  die "QELI_DEB does not name a regular package file: $QELI_DEB"
fi

# Serialize the whole transaction, including rollback; apt/dpkg locks cover
# individual commands only. Keep the lock outside service-owned directories.
command -v flock >/dev/null || die "flock is required for safe server updates."
UPDATE_LOCK_DIR=/run/qeli-updater
[ ! -L "$UPDATE_LOCK_DIR" ] || die "updater lock directory is a symlink."
if [ ! -e "$UPDATE_LOCK_DIR" ]; then install -d -o root -g root -m 700 "$UPDATE_LOCK_DIR"; fi
[ "$(stat -c '%u %a %F' "$UPDATE_LOCK_DIR")" = '0 700 directory' ] \
  || die "updater lock directory must be root-owned0700."
UPDATE_LOCK="$UPDATE_LOCK_DIR/lock"
if [ -L "$UPDATE_LOCK" ] || { [ -e "$UPDATE_LOCK" ] && [ ! -f "$UPDATE_LOCK" ]; }; then
  die "updater lock must be a regular nonlinked file."
fi
exec {UPDATE_LOCK_FD}>"$UPDATE_LOCK"
flock -n "$UPDATE_LOCK_FD" || die "another qeli update is in progress."

command -v qeli >/dev/null 2>&1 || command -v docker >/dev/null 2>&1 \
  || die "qeli is not installed — run install-qeli-server.sh first."

# Strip a leading 'v' from a tag so v0.7.9 and 0.7.9 compare equal.
norm(){ printf '%s' "$1" | sed 's/^v//'; }

QBIN=/usr/bin/qeli
CUR=""
if [ -x "$QBIN" ]; then
  CUR="$("$QBIN" --version 2>/dev/null | awk '{print $2}')"
fi
PREV_PKG_VERSION="$(dpkg-query -W -f='${Version}' qeli 2>/dev/null || true)"
echo "Installed version: ${CUR:-unknown}"

# ── Docker deployment? update by pulling the image + RECREATING the container ──
# Detected host-side, when qeli is NOT a dpkg pkg. Match every container name our own
# deployments use: the bundled compose calls it `qeli-server`, a hand-rolled `docker run`
# usually `qeli`. Matching only "qeli" meant a compose deployment was NOT detected and fell
# through to the host .deb branch — i.e. the script tried to apt-install a package onto a
# machine that runs qeli in a container. (S-09)
CONTAINER=""
if ! dpkg -s qeli >/dev/null 2>&1 && command -v docker >/dev/null 2>&1; then
  for cand in "$SERVICE" "${SERVICE}-server"; do
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$cand"; then
      CONTAINER="$cand"; break
    fi
  done
fi
if [ -n "$CONTAINER" ]; then
  # PID 1 is Qeli in the shipped image. Support Compose init:true as well:
  # in that case the Qeli supervisor is a direct child of the container init.
  docker_service_ready() {
    local container="$1" image="$2" helper="${3:-}" worker previous="" attempt input=/dev/null
    local -a exec_args=(exec)
    if [ -n "$helper" ]; then
      exec_args+=(-i)
      input="$helper"
    fi
    for ((attempt=0; attempt<15; attempt++)); do
      [ "$(docker inspect -f '{{ .State.Running }} {{ .Image }}' "$container")" = "true $image" ] || return 1
      if worker="$(docker "${exec_args[@]}" "$container" /bin/sh -ec '
        probe=/usr/local/bin/qeli
        if [ "$1" = legacy ]; then
          umask 077
          scratch=$(mktemp -d /tmp/qeli-ready.XXXXXXXX)
          probe="$scratch/qeli"
          trap '"'"'rm -f -- "$probe"; rmdir -- "$scratch"'"'"' EXIT
          cat > "$probe"
          chmod 700 "$probe"
        fi
        for pid in 1 $(cat /proc/1/task/1/children); do
          if [ "$(cat "/proc/$pid/comm" 2>/dev/null)" = qeli ]; then
            "$probe" server-ready --supervisor-pid "$pid"
            exit $?
          fi
        done
        exit 1
      ' sh "${helper:+legacy}" < "$input" 2>/dev/null)" && [[ "$worker" =~ ^[1-9][0-9]*$ ]]; then
        if [ "$worker" = "$previous" ]; then
          return 0
        fi
        previous="$worker"
      else
        previous=""
      fi
      sleep 2
    done
    return 1
  }

  # The 0.8.6 image already speaks the legacy worker "ready" protocol, but
  # does not have the CLI command that authenticates its socket/PID. Run the
  # new read-only probe in the restored container, never the old image on
  # the host, and never treat a running container as a ready worker.
  docker_rollback_ready() {
    local container="$1" image="$2" candidate="$3" helper
    if docker exec "$container" /usr/local/bin/qeli server-ready --help >/dev/null 2>&1; then
      docker_service_ready "$container" "$image"
      return
    fi
    helper="$(mktemp)" || return 1
    QELI_TMP_PATHS+=("$helper")
    docker run --rm --network none --read-only --entrypoint /bin/cat "$candidate" /usr/local/bin/qeli > "$helper" &&
      [ -s "$helper" ] &&
      docker_service_ready "$container" "$image" "$helper"
  }

  # Pull the image the container ACTUALLY runs, not a hardcoded one. The bundled compose
  # references `qeli:latest`, built locally (release/docker/README.md) and present in no
  # registry — pulling ghcr.io/... and then recreating from the compose file made the pull
  # a no-op while the script still reported success.
  IMG="$(docker inspect -f '{{ .Config.Image }}' "$CONTAINER")" \
    || die "could not identify the image for '$CONTAINER'."
  [ -n "$IMG" ] || die "container '$CONTAINER' has no recorded image."
  running_img="$(docker inspect -f '{{ .Image }}' "$CONTAINER")" \
    || die "could not identify the running image for '$CONTAINER'."
  [ -n "$running_img" ] || die "container '$CONTAINER' has no running image ID."

  # Docker treats the part before the first `/` as a registry only when it contains a dot
  # or a colon (or is localhost). A bare `qeli:latest` is not from a registry: pulling it
  # would query Docker Hub for an unrelated image.
  pullable=no
  case "$IMG" in
    */*) case "${IMG%%/*}" in *.*|*:*|localhost) pullable=yes ;; esac ;;
  esac
  if [ "$pullable" = no ]; then
    die "container '$CONTAINER' runs the locally-built image '$IMG', which exists in no
registry — there is nothing to pull, and reporting an update that never happened would be
worse than stopping. Rebuild and recreate it yourself:
  docker buildx build -f release/docker/Dockerfile -t $IMG --load .
  docker compose -f release/docker/docker-compose.yml up -d
See release/docker/README.md."
  fi

  log "Docker deployment detected ($CONTAINER) — pulling $IMG"
  docker pull "$IMG"
  pulled_img="$(docker image inspect -f '{{ .Id }}' "$IMG")" || die "could not read the pulled image ID."
  [ -n "$pulled_img" ] || die "the pulled image has no ID."
  if [ "$running_img" = "$pulled_img" ] &&
    ! docker exec "$CONTAINER" /usr/local/bin/qeli server-ready --help >/dev/null 2>&1; then
    die "the container already runs the requested legacy image; it was left running because its VPN readiness cannot be verified by this updater."
  fi

  proj="$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project" }}' "$CONTAINER")"
  if [ -n "$proj" ] && [ "$proj" != '<no value>' ]; then
    docker compose version >/dev/null 2>&1 || die "Docker Compose is required to update '$CONTAINER'."
    workdir="$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project.working_dir" }}' "$CONTAINER")"
    files="$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project.config_files" }}' "$CONTAINER")"
    compose_service="$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.service" }}' "$CONTAINER")"
    env_files="$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project.environment_file" }}' "$CONTAINER")"
    [ -d "$workdir" ] && [ -n "$files" ] && [[ "$proj" =~ ^[a-z0-9][a-z0-9_-]*$ && "$compose_service" =~ ^[a-zA-Z0-9_][a-zA-Z0-9._-]*$ ]] \
      || die "original Compose directory, configuration files or service could not be recovered."
    compose=(docker compose --project-name "$proj" --project-directory "$workdir")
    IFS=, read -r -a config_paths <<< "$files"
    [ "${#config_paths[@]}" -gt 0 ] || die "no original Compose files."
    for path in "${config_paths[@]}"; do
      [[ "$path" = /* && -f "$path" ]] || die "original Compose file is unavailable: $path"
      compose+=(-f "$path")
    done
    if [ -n "$env_files" ] && [ "$env_files" != '<no value>' ]; then
      IFS=, read -r -a env_paths <<< "$env_files"
      for path in "${env_paths[@]}"; do
        [[ "$path" = /* && -f "$path" ]] || die "original Compose env file is unavailable: $path"
        compose+=(--env-file "$path")
      done
    fi

    cd "$workdir" || die "original Compose working directory is unavailable."
    running_id="$(docker inspect -f '{{ .Id }}' "$CONTAINER")"
    selected_id="$("${compose[@]}" ps -aq "$compose_service")" || die "could not resolve the original Compose service."
    [[ "$selected_id" =~ ^[0-9a-f]{12,64}$ ]] \
      && [ -n "$running_id" ] && [ "$running_id" = "$(docker inspect -f '{{ .Id }}' "$selected_id")" ] \
      || die "reloaded Compose configuration did not select '$CONTAINER'."
    resolved_image="$("${compose[@]}" config --images "$compose_service")" \
      || die "could not resolve the Compose service's image."
    [ "$resolved_image" = "$IMG" ] || die "Compose no longer resolves '$compose_service' to '$IMG'."

    compose_container_hash() {
      docker inspect -f '{{ index .Config.Labels "com.docker.compose.config-hash" }}' "$1"
    }

    running_hash="$(compose_container_hash "$selected_id")" \
      || die "could not read the running Compose service configuration hash."
    [[ "$running_hash" =~ ^[0-9a-f]{64}$ ]] \
      || die "the running container does not have a verifiable Compose service configuration hash."

    compose_model_digest() {
      local model service_hash
      # Render first: some Compose versions omit service env_file values from
      # config --hash on the original files. Hash the resolved service instead.
      # The selected service can still carry a Compose profile in this model.
      model="$("${compose[@]}" config "$compose_service")" || return 1
      service_hash="$(printf '%s\n' "$model" | docker compose --project-name "$proj" \
        --project-directory "$workdir" --profile '*' -f - config --hash "$compose_service")" || return 1
      [ "$service_hash" = "$compose_service $running_hash" ] || return 1
      printf '%s\n' "$model" | sha256sum
    }

    admitted_model="$(compose_model_digest)" \
      || die "Compose service configuration differs from the running container or could not be verified."

    # Compose's service hash excludes scaling. The selected service has exactly
    # one container, so preserve that scale explicitly on upgrade and rollback.
    compose_up=(up -d --no-deps --no-build --pull never --scale "$compose_service=1" "$compose_service")
    log "Compose deployment ($proj) — recreating $compose_service"
    if "${compose[@]}" "${compose_up[@]}" \
      && selected_id="$("${compose[@]}" ps -aq "$compose_service")" \
      && [[ "$selected_id" =~ ^[0-9a-f]{12,64}$ ]] \
      && [ "$(compose_container_hash "$selected_id")" = "$running_hash" ] \
      && docker_service_ready "$selected_id" "$pulled_img"; then
      echo "Done — $compose_service is running $pulled_img and the VPN worker is ready."
      exit 0
    fi

    echo "Qeli is not running from the pulled image with a ready VPN worker." >&2
    [ "$running_img" != "$pulled_img" ] \
      || die "VPN readiness failed on the existing image '$running_img'."
    # Keep the original file labels on the replacement container, but refuse
    # another recreation if those files now resolve to a different project.
    [ "$(compose_model_digest)" = "$admitted_model" ] \
      || die "Compose configuration changed during the update; automatic rollback was refused."
    if docker image tag "$running_img" "$IMG" \
      && "${compose[@]}" "${compose_up[@]}" \
      && selected_id="$("${compose[@]}" ps -aq "$compose_service")" \
      && [[ "$selected_id" =~ ^[0-9a-f]{12,64}$ ]] \
      && [ "$(compose_container_hash "$selected_id")" = "$running_hash" ]; then
      if docker_rollback_ready "$selected_id" "$running_img" "$pulled_img"; then
        die "Docker update failed — rolled back to '$running_img' and confirmed VPN readiness."
      fi
      die "Docker update failed — previous image selected, but VPN readiness could not be confirmed."
    fi
    die "Docker update failed — could not restore '$running_img' for '$compose_service'."
  fi

  # Non-compose: if the running container already IS the freshly pulled image, a restart
  # is all that's needed. Otherwise recreating requires the original `docker run` flags,
  # which cannot be reconstructed reliably — refuse to pretend a restart updated it. (S-09)
  if [ -n "$running_img" ] && [ "$running_img" = "$pulled_img" ]; then
    log "Container already runs the latest image — restarting"
    docker restart "$CONTAINER"
    docker_service_ready "$CONTAINER" "$pulled_img" || die "VPN worker did not report readiness after restart."
    echo "Done — already on the newest image and the VPN worker is ready."
    exit 0
  fi
  die "pulled a newer image, but '$CONTAINER' was not started from compose, so this script
cannot recreate it safely (its original run flags are unknown — a plain restart would keep
the OLD image). Recreate it yourself:
  docker stop $CONTAINER && docker rm $CONTAINER
  docker run -d --name $CONTAINER <your original flags> $IMG
or, if you use compose:  docker compose up -d"
fi

# ── 1. resolve the .deb to install ──────────────────────────────────────────
ensure_deps
HOST_DEB_ARCH="$(dpkg --print-architecture)"
LATEST_TAG=""
if [ -n "${QELI_DEB:-}" ] && [ -f "${QELI_DEB}" ]; then
  log "Using local .deb: $QELI_DEB"
  TMP_DEB="$QELI_DEB"
  DEB_NAME="$(basename "$QELI_DEB")"
  SHA_URL=""
else
  log "Checking the latest release"
  RELEASES_JSON="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases")"
  LATEST_TAG="$(printf '%s' "$RELEASES_JSON" | jq -r 'map(select(.draft|not))|.[0].tag_name // empty')"
  DEB_URL="$(printf '%s' "$RELEASES_JSON" | jq -r --arg arch "$HOST_DEB_ARCH" 'map(select(.draft|not))|.[0].assets[]
             | select(.name|endswith("_" + $arch + ".deb")) | .browser_download_url' | head -n1)"
  SHA_URL="$(printf '%s' "$RELEASES_JSON" | jq -r 'map(select(.draft|not))|.[0].assets[]
             | select(.name=="SHA256SUMS") | .browser_download_url' | head -n1)"
  [ -n "$DEB_URL" ] || die "no .deb asset for Debian architecture ${HOST_DEB_ARCH} found in the latest release."
  echo "  latest release: ${LATEST_TAG:-?}"

  # Skip when already current (or when the installed build is NEWER than the
  # release, e.g. a local/pre-release build) — unless --force / QELI_FORCE=1.
  if [ "$FORCE" != "1" ] && [ -n "$LATEST_TAG" ] && [ -n "$CUR" ]; then
    L="$(norm "$LATEST_TAG")"
    if [ "$L" = "$CUR" ]; then
      echo "Already on the latest version ($CUR) — nothing to do.  (--force to reinstall.)"
      exit 0
    fi
    NEWEST="$(printf '%s\n%s\n' "$CUR" "$L" | sort -V | tail -n1)"
    if [ "$NEWEST" = "$CUR" ]; then
      echo "Installed version ($CUR) is newer than the latest release ($L) — skipping.  (--force to override.)"
      exit 0
    fi
    echo "  update available: ${CUR} → ${L}"
  fi

  log "Downloading the .deb"
  echo "  $DEB_URL"
  TMP_DEB="$(mktemp --suffix=.deb)"
  QELI_TMP_PATHS+=("$TMP_DEB")
  curl -fL --retry 3 -o "$TMP_DEB" "$DEB_URL"
  DEB_NAME="$(basename "$DEB_URL")"
fi

# ── 2. verify the download against SHA256SUMS — FAIL CLOSED (S-10) ──────────
# A download pulled from GitHub is only trusted once its SHA256 is checked against the
# release's SHA256SUMS. A missing sums file or an unlisted .deb aborts the install
# unless the operator explicitly opts out with QELI_ALLOW_UNVERIFIED=1. A locally supplied
# QELI_DEB is the operator's own artefact and is exempt.
ALLOW_UNVERIFIED="${QELI_ALLOW_UNVERIFIED:-0}"
if [ -n "${SHA_URL:-}" ]; then
  echo "  verifying SHA256"
  TMP_SHA="$(mktemp)"
  QELI_TMP_PATHS+=("$TMP_SHA")
  curl -fL --retry 3 -o "$TMP_SHA" "$SHA_URL"
  WANT="$(awk -v n="$DEB_NAME" '{sub(/\r$/, "", $2); if ($2==n) {print $1; exit}}' "$TMP_SHA")"
  GOT="$(sha256sum "$TMP_DEB" | awk '{print $1}')"
  rm -f "$TMP_SHA"
  if [ -z "$WANT" ]; then
    if [ "$ALLOW_UNVERIFIED" = "1" ]; then
      echo "  WARNING: $DEB_NAME not listed in SHA256SUMS — installing anyway (QELI_ALLOW_UNVERIFIED=1)"
    else
      die "$DEB_NAME is not listed in the release SHA256SUMS — refusing to install an unverifiable download. Set QELI_ALLOW_UNVERIFIED=1 to override."
    fi
  elif [ "$WANT" != "$GOT" ]; then
    die "SHA256 mismatch for $DEB_NAME (want $WANT, got $GOT) — refusing to install."
  else
    echo "  SHA256 OK"
  fi
elif [ -z "${QELI_DEB:-}" ]; then
  # Downloaded from GitHub but the release published NO SHA256SUMS at all — fail closed.
  if [ "$ALLOW_UNVERIFIED" = "1" ]; then
    echo "  WARNING: release has no SHA256SUMS — installing unverified (QELI_ALLOW_UNVERIFIED=1)"
  else
    die "the release publishes no SHA256SUMS — cannot verify the download. Set QELI_ALLOW_UNVERIFIED=1 to override, or pass QELI_DEB=<path>."
  fi
fi

# Optional: verify the signed attestation (R-02). A checksum only says "this matches what
# the release lists" — an attacker who can rewrite the assets rewrites SHA256SUMS too. The
# attestation is signed via OIDC and bound to the repository, so it survives that. Requires
# the `gh` CLI, which servers generally do not have, so this is opt-in rather than a new
# hard dependency: set QELI_VERIFY_ATTESTATION=1 to require it.
if [ "${QELI_VERIFY_ATTESTATION:-0}" = "1" ] && [ -z "${QELI_DEB:-}" ]; then
  if command -v gh >/dev/null 2>&1; then
    echo "  verifying build attestation"
    gh attestation verify "$TMP_DEB" --repo "$REPO" >/dev/null 2>&1 \
      || die "attestation verification FAILED for $DEB_NAME — this artifact was not attested by $REPO. Refusing to install."
    echo "  attestation OK"
  else
    die "QELI_VERIFY_ATTESTATION=1 but the 'gh' CLI is not installed — cannot verify. Install gh, or unset the variable to rely on the SHA256 check alone."
  fi
fi

# Check the package itself before backups, cache mutation or installation.
DEB_PACKAGE="$(dpkg-deb -f "$TMP_DEB" Package)" || die "cannot read package metadata."
DEB_VERSION="$(dpkg-deb -f "$TMP_DEB" Version)" || die "cannot read package version."
DEB_ARCH="$(dpkg-deb -f "$TMP_DEB" Architecture)" || die "cannot read package architecture."
[ "$DEB_PACKAGE" = qeli ] && [ -n "$DEB_VERSION" ] || die "the supplied package is not qeli."
case "$DEB_ARCH" in
  "$HOST_DEB_ARCH"|all) ;;
  *) die "package architecture ${DEB_ARCH} is incompatible with host ${HOST_DEB_ARCH}." ;;
esac

# ── 3. prepare the rollback path: the previous .deb, and the binary as a fallback ──
# Rolling back by copying the old BINARY over the new one leaves dpkg recording the NEW
# version, with the new package's files still on disk. The next `apt upgrade` or
# `apt --fix-broken install` then silently puts the broken binary back, and in the
# meantime `qeli --version` disagrees with `dpkg -s qeli` — which is what made the version
# check at the top of this script see "an update is available" on every single run.
# So the primary rollback is a PACKAGE downgrade, and for that a copy of the previously
# installed .deb has to exist: nothing republishes a superseded pre-release into apt.
# We cache each .deb we install here; the binary copy stays as a last resort for boxes
# updated before this cache existed. (Audit 2026-07-27, O6)
# The cache must NOT live under /var/lib/qeli: postinst does `chown -R qeli:qeli` on it
# (and `qeli set-service-user` repeats it), so the unprivileged service account owns that
# directory. Whoever owns a directory decides what its entries resolve to — so the account
# the daemon runs as could replace `packages/` with its own directory (or a symlink) and
# drop in a .deb of its choosing. This script then runs, as root,
# `apt-get install --allow-downgrades` on that file, executing its maintainer scripts as
# root: a straight service-account-to-root escalation through the very privsep that
# `User=qeli` exists to provide. /var/cache is root-owned and is where cached packages
# belong anyway. (Audit 2026-08-04, H-10)
PKG_CACHE="/var/cache/qeli"
# Refuse to touch it unless it is a real directory owned by root and not writable by
# anyone else. A symlink here would make the `chmod` below chmod the TARGET.
if [ -L "$PKG_CACHE" ]; then
  echo "Refusing to use $PKG_CACHE: it is a symlink" >&2
  exit 1
fi
if [ -e "$PKG_CACHE" ]; then
  CACHE_STAT="$(stat -c '%U %a %F' "$PKG_CACHE" 2>/dev/null || echo '? ? ?')"
  case "$CACHE_STAT" in
    "root 700 directory") : ;;
    *)
      echo "Refusing to use $PKG_CACHE: expected a root-owned 0700 directory, got: $CACHE_STAT" >&2
      exit 1
      ;;
  esac
fi
# The legacy directory is service-owned. Root ownership of an entry does not
# authorize its bytes: directory writers can replace it between find and copy.
# Never import packages from it into a root-executed rollback cache.
OLD_PKG_CACHE="/var/lib/qeli/packages"
if [ -e "$OLD_PKG_CACHE" ] || [ -L "$OLD_PKG_CACHE" ]; then
  echo "  ignoring legacy service-owned rollback cache: $OLD_PKG_CACHE" >&2
fi
BAK=""
if [ -n "$QBIN" ] && [ -f "$QBIN" ]; then
  BAK="${QBIN}.prev-${CUR:-unknown}"
  cp -a "$QBIN" "$BAK" 2>/dev/null && echo "  backed up current binary → $BAK" || BAK=""
fi
PREV_DEB=""
if [ -d "$PKG_CACHE" ] && [ -n "$CUR" ]; then
  # -type f (not -L) so a planted symlink never matches, and -user root so only a package
  # this script itself cached can be fed back to `apt-get install`. (Audit 2026-08-04, H-10)
  PREV_DEB="$(find "$PKG_CACHE" -maxdepth 1 -type f -user root -name "qeli_${PREV_PKG_VERSION:-$CUR}_*.deb" 2>/dev/null | sort | head -n1 || true)"
fi
if [ -n "$PREV_DEB" ]; then
  echo "  rollback package on hand: $PREV_DEB"
else
  echo "  no cached .deb for ${CUR:-unknown} — a rollback would restore only the binary"
fi

# /run is suitable for the transaction lock, but is often mounted noexec.
# Keep the probe on the installed binary's filesystem, outside the package's
# filenames, so it remains executable and survives a downgrade. Never stage
# an executable in a service-owned or publicly writable directory.
PROBE_PARENT="$(dirname "$QBIN")"
case "$(stat -c '%u %a %F' "$PROBE_PARENT")" in
  "0 755 directory"|"0 750 directory"|"0 700 directory") ;;
  *) die "unsafe probe parent: $PROBE_PARENT must be a root-owned, non-writable directory." ;;
esac
PROBE_DIR="$(mktemp -d "$PROBE_PARENT/.qeli-probe.XXXXXXXX")" \
  || die "cannot create the private probe directory in $PROBE_PARENT."
CANDIDATE="$PROBE_DIR/qeli"
QELI_TMP_PATHS+=("$CANDIDATE" "$CANDIDATE.stderr")
extract_candidate() {
  dpkg-deb --fsys-tarfile "$TMP_DEB" | tar -xOf - "$1" > "$CANDIDATE"
}
if ! extract_candidate ./usr/bin/qeli 2>/dev/null && ! extract_candidate usr/bin/qeli 2>/dev/null; then
  die "cannot extract the Qeli binary from the candidate package."
fi
chmod 700 "$CANDIDATE"
PROBE="$CANDIDATE"
if probe_output="$("$PROBE" server-ready --help 2>&1)"; then
  :
else
  probe_rc=$?
  printf 'Candidate %s (%s): server-ready --help failed (exit %s): %s\n' \
    "$DEB_VERSION" "$PROBE" "$probe_rc" "${probe_output:-no diagnostic output}" >&2
  # Only an explicitly unsupported subcommand is a legacy package. A loader,
  # permission or execution failure must not be masked by a working backup.
  if [ "$probe_rc" != 2 ] || [[ "$probe_output" != *"unrecognized subcommand 'server-ready'"* ]]; then
    die "cannot run the candidate readiness probe; package not installed."
  fi
  [ -n "$BAK" ] || die "legacy candidate has no server-ready and no backup probe is available."
  if probe_output="$("$BAK" server-ready --help 2>&1)"; then
    :
  else
    probe_rc=$?
    die "backup $BAK: server-ready --help failed (exit $probe_rc): ${probe_output:-no diagnostic output}"
  fi
  PROBE="$BAK"
fi

# ── 4. install the package (deps already satisfied from the first install) ──
log "Installing the update"
UPDATE_INSTALLED=0
if apt-get install -y --reinstall --no-install-recommends "$TMP_DEB" \
  || { dpkg -i "$TMP_DEB" || true; apt-get install -y --no-install-recommends -f; }; then
  INSTALLED="$(dpkg-query -W -f='${Status} ${Version} ${Architecture}' qeli 2>/dev/null || true)"
  if [ "$INSTALLED" = "install ok installed ${DEB_VERSION} ${DEB_ARCH}" ] \
    && cmp -s "$QBIN" "$CANDIDATE"; then
    UPDATE_INSTALLED=1
  else
    echo "Package installation did not configure the requested qeli --version — attempting rollback." >&2
  fi
else
  echo "Package installation failed — attempting rollback." >&2
fi

# Require the same supervisor and ready worker on two consecutive samples.
# The probe verifies the worker's PID and handles older workers after rollback.
service_healthy() {
  local pid initial="" worker previous="" attempt
  sleep 2
  for ((attempt=0; attempt<15; attempt++)); do
    pid="$(systemctl show -p MainPID --value "$SERVICE" 2>/dev/null)" || return 1
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
    [ -z "$initial" ] || [ "$initial" = "$pid" ] || return 1
    initial="$pid"
    systemctl is-active --quiet "$SERVICE" || return 1
    if worker="$("$PROBE" server-ready --supervisor-pid "$pid" 2>"$CANDIDATE.stderr")" \
      && [[ "$worker" =~ ^[1-9][0-9]*$ ]]; then
      if [ "$previous" = "$worker" ] \
        && [ "$(systemctl show -p MainPID --value "$SERVICE" 2>/dev/null)" = "$pid" ]; then
        return 0
      fi
      previous="$worker"
    else
      previous=""
    fi
    sleep 2
  done
  echo "VPN worker did not report stable readiness." >&2
  if [ -s "$CANDIDATE.stderr" ]; then
    printf 'Last server-ready diagnostic: %s\n' "$(<"$CANDIDATE.stderr")" >&2
  fi
  return 1
}

log "Restarting ${SERVICE}"
if [ "$UPDATE_INSTALLED" = 1 ] && systemctl restart "$SERVICE" && service_healthy; then
  # Publish the candidate cache entry only after readiness, including on a same-version reinstall.
  if install -d -o root -g root -m 700 "$PKG_CACHE" \
    && cache_temp="$(mktemp "$PKG_CACHE/.candidate.XXXXXXXX")"; then
    QELI_TMP_PATHS+=("$cache_temp")
    if ! { install -o root -g root -m 600 "$TMP_DEB" "$cache_temp" \
      && mv -fT -- "$cache_temp" "$PKG_CACHE/qeli_${DEB_VERSION}_${DEB_ARCH}.deb"; }; then
      echo "  (could not cache the .deb; a future rollback may need the binary backup)"
    fi
  else
    echo "  (could not prepare the package cache)"
  fi
  NEW="$("$QBIN" --version 2>/dev/null | awk '{print $2}')"
  log "Done — ${CUR:-?} → ${NEW:-?}"
  [ -n "$LATEST_TAG" ] && echo "Release notes: https://github.com/${REPO}/releases/tag/${LATEST_TAG}"
  # keep only the most recent rollback binary; drop older ones
  [ -n "$BAK" ] && find "$(dirname "$QBIN")" -maxdepth 1 -name "$(basename "$QBIN").prev-*" \
      ! -name "$(basename "$BAK")" -delete 2>/dev/null || true
  # …and only the two most recent cached packages (the running one + its predecessor).
  find "$PKG_CACHE" -maxdepth 1 -type f -name '*.deb' -printf '%T@ %p\n' 2>/dev/null \
    | sort -rn | tail -n +3 | cut -d' ' -f2- | xargs -r rm -f 2>/dev/null || true
  exit 0
fi

echo "Service failed to start after the update — attempting rollback…" >&2
# 1 = the package was downgraded (dpkg and the binary agree again), 2 = only the binary
# was restored (dpkg still records the NEW version — say so loudly, because the next
# `apt upgrade` will undo it). (Audit 2026-07-27, O6)
ROLLED_BACK=0
if [ -n "$PREV_DEB" ] && [ -f "$PREV_DEB" ]; then
  echo "  reinstalling the previous package: $PREV_DEB" >&2
  systemctl stop "$SERVICE" 2>/dev/null || true
  PREV_NAME="$(dpkg-deb -f "$PREV_DEB" Package 2>/dev/null || true)"
  PREV_VERSION="$(dpkg-deb -f "$PREV_DEB" Version 2>/dev/null || true)"
  PREV_ARCH="$(dpkg-deb -f "$PREV_DEB" Architecture 2>/dev/null || true)"
  if [ "$PREV_NAME" = qeli ] && [ "$PREV_VERSION" = "${PREV_PKG_VERSION:-$CUR}" ] \
    && { [ "$PREV_ARCH" = "$HOST_DEB_ARCH" ] || [ "$PREV_ARCH" = all ]; } \
    && apt-get install -y --allow-downgrades --reinstall --no-install-recommends "$PREV_DEB" \
    && [ "$(dpkg-query -W -f='${Status} ${Version} ${Architecture}' qeli 2>/dev/null || true)" \
         = "install ok installed ${PREV_VERSION} ${PREV_ARCH}" ] \
    && { [ -z "$BAK" ] || cmp -s "$QBIN" "$BAK"; }; then
    ROLLED_BACK=1
  else
    echo "  package downgrade failed — falling back to the binary copy" >&2
  fi
fi
if [ "$ROLLED_BACK" = "0" ] && [ -n "$BAK" ] && [ -f "$BAK" ]; then
  systemctl stop "$SERVICE" 2>/dev/null || true
  if cp -a "$BAK" "$QBIN"; then
    ROLLED_BACK=2
  fi
fi
if [ "$ROLLED_BACK" != "0" ]; then
  if systemctl restart "$SERVICE" && service_healthy; then
    if [ "$ROLLED_BACK" = "2" ]; then
      echo "" >&2
      echo "WARNING: only the BINARY was rolled back — dpkg still records qeli ${DEB_VERSION}." >&2
      echo "         The next 'apt upgrade' or 'apt --fix-broken install' WILL restore the broken" >&2
      echo "         binary, and 'qeli --version' now disagrees with 'dpkg -s qeli'. Reinstall the" >&2
      echo "         previous package by hand as soon as you can:" >&2
      echo "           apt-get install -y --allow-downgrades ./qeli_${CUR:-<old>}_$(dpkg --print-architecture 2>/dev/null || echo amd64).deb" >&2
    fi
    die "update failed to start — rolled back to ${CUR}. Investigate: journalctl -u ${SERVICE} -e"
  fi
fi
die "update failed AND rollback failed — ${SERVICE} is DOWN. Check now: journalctl -u ${SERVICE} -e"
