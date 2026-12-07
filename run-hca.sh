#!/bin/sh
# ==========================================================================
#  Host Compromise Assessment (HCA) - Linux/Unix launcher (POSIX sh)
#  Usage:   sh run-hca.sh                 (defaults: 30 days, output in /var/tmp)
#           sh run-hca.sh -d 60 -o /mnt/usb
#  What it does:
#   1. Re-runs itself with sudo if not root (asks for your password).
#   2. Checks bash 4+, free space and Python (for the PDF report).
#   3. Repairs Windows line endings if the files were copied through Windows.
#   4. Runs hca-linux.sh at low CPU and disk priority.
# ==========================================================================
DIR=$(cd "$(dirname "$0")" && pwd)
S="$DIR/hca-linux.sh"
say() { printf '[HCA] %s\n' "$*"; }

[ -f "$S" ] || { say "hca-linux.sh not found next to this launcher. Extract the whole archive first."; exit 1; }

# 1. Root
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then say "Root needed; re-running with sudo..."; exec sudo sh "$0" "$@"
  elif command -v su >/dev/null 2>&1; then say "Root needed; enter the root password."; exec su -c "sh '$0' $*" root
  else say "Run this as root (no sudo or su found)."; exit 1; fi
fi

# 2. Bash 4+
if ! command -v bash >/dev/null 2>&1; then
  say "bash is not installed. Install it first: Alpine 'apk add bash coreutils findutils grep procps iproute2', BusyBox systems need GNU tools."; exit 2
fi
bash -c '[ "${BASH_VERSINFO[0]}" -ge 4 ]' || { say "bash 4 or later is required (found $(bash -c 'echo $BASH_VERSION')). On very old systems run the script from a newer host against a mounted image."; exit 2; }

# HCAT Hub settings from hcat-hub.conf next to this launcher (read as text, never executed)
CONF="$(dirname "$S")/hcat-hub.conf"
if [ -f "$CONF" ]; then
  cv() { sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$CONF" | tr -d '\r"' | head -1; }
  [ -n "$(cv HUB_URL)" ] && export HCA_HUB_URL="$(cv HUB_URL)"
  [ -n "$(cv HUB_TOKEN)" ] && export HCA_UPLOAD_TOKEN="$(cv HUB_TOKEN)"
  [ -n "$(cv HUB_INSECURE)" ] && export HCA_HUB_INSECURE="$(cv HUB_INSECURE)"
  case " $* " in *" -s "*) ;; *) [ "$(cv COLLECT_SAMPLES)" = "1" ] && set -- "$@" -s ;; esac
  case " $* " in *" -i "*) ;; *) [ -n "$(cv IOC_FILE)" ] && [ -f "$(dirname "$S")/$(cv IOC_FILE)" ] && set -- "$@" -i "$(dirname "$S")/$(cv IOC_FILE)" ;; esac
  [ -n "${HCA_HUB_URL:-}" ] && say "Results will be uploaded to HCAT Hub: $HCA_HUB_URL"
fi

# Default arguments
case " $* " in *" -d "*) ;; *) set -- -d 30 "$@" ;; esac
OUTDIR=/var/tmp
case " $* " in *" -o "*) OUTDIR=$(echo " $* " | sed -n 's/.* -o \([^ ]*\).*/\1/p') ;; *) set -- "$@" -o "$OUTDIR" ;; esac
mkdir -p "$OUTDIR" 2>/dev/null || { say "Cannot create output folder $OUTDIR (read-only or no permission). Use -o with a writable path."; exit 3; }
FREE=$(df -Pk "$OUTDIR" 2>/dev/null | awk 'NR==2 {print int($4/1024)}')
[ -n "$FREE" ] && [ "$FREE" -lt 1024 ] && { say "Only ${FREE} MB free in $OUTDIR; at least 1 GB is needed. Use -o with another disk or a USB drive."; exit 3; }

# Python for the PDF
if ! command -v python3 >/dev/null 2>&1 && ! command -v python >/dev/null 2>&1 && ! command -v python2 >/dev/null 2>&1; then
  say "Python not found: the assessment will still run and produce HTML, CSV and text reports, but no PDF."
fi

# 3. Windows line endings
RUN="$S"
if grep -q "$(printf '\r')" "$S" 2>/dev/null; then
  RUN=$(mktemp /tmp/hca-run.XXXXXX) && tr -d '\r' < "$S" > "$RUN" && say "Removed Windows line endings (working copy $RUN)."
fi

# 4. Run
say "Starting assessment (usually 2 to 20 minutes). Output folder: $OUTDIR"
if command -v ionice >/dev/null 2>&1; then exec ionice -c3 nice -n 19 bash "$RUN" "$@"; else exec nice -n 19 bash "$RUN" "$@"; fi
