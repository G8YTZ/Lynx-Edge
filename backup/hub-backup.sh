#!/usr/bin/env bash
# A nightly, encrypted copy of a Lynx-Edge hub's settings and Lynx Control's
# keys, fetched by a Synology (or any Linux machine) over SSH.
#
#   bash hub-backup.sh setup [FOLDER]    once: makes the keys, says what to do, takes the first copy
#   bash hub-backup.sh                   take a copy: for the scheduler
#   bash hub-backup.sh restore FILE      unpack a copy into a new folder here
#
# The hub's machine never calls out, holds no password of yours, and learns
# nothing about where the copies go. The key it is given can run one command,
# which hands over those files, and nothing else. They are encrypted before
# they touch this disk, so the folder can safely go on to a cloud service.
# The passphrase and the SSH key stay beside this script, outside that folder.
set -euo pipefail
umask 077

HUB="justin_g8ytz@batc.org.uk" PORT=22020
FOLDER="/volume1/LynxBackup"
KEEP_DAYS=30 KEEP_MONTHLY=12         # every copy for a month, then those of the first of each month for a year

HOME_DIR="${LYNX_BACKUP_HOME:-$HOME/.lynx-backup}"
[ "$(basename "$(dirname "$(readlink -f "$0")")")" = ".lynx-backup" ] && HOME_DIR=$(dirname "$(readlink -f "$0")")
CONF="$HOME_DIR/conf" KEY="$HOME_DIR/id_ed25519" PASS="$HOME_DIR/passphrase"
[ -f "$CONF" ] && . "$CONF"
die() { echo "FAILED: $*" >&2; exit 1; }
seal()   { openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass "file:$PASS"; }
unseal() { openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass "file:$PASS"; }

fetch() {                               # -4: a name can also lead to an IPv6 address that doesn't answer
    ssh -4 -T -n -p "$PORT" -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=20 -o ServerAliveInterval=15 \
        -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$HOME_DIR/known_hosts" "$HUB" 2>"$1" | seal > "$2"
}

copy() {
    [ -f "$KEY" ] && [ -f "$PASS" ] || die "not set up yet: bash $0 setup"
    [ -d "$FOLDER" ] || die "the folder $FOLDER isn't there."
    local new="$FOLDER/hub-$(date +%F-%H%M).tar.gz.enc" tmp="$HOME_DIR/new.enc" list said="$HOME_DIR/ssh.log"
    rm -f "$tmp"
    local n got=""
    for n in 1 2 3; do                  # a file may change as it is read, or the line drop
        [ $n = 1 ] || { echo "Couldn't fetch it ($(tail -n 1 "$said")). Trying again in a minute..."; sleep "${LYNX_BACKUP_WAIT:-60}"; }
        fetch "$said" "$tmp" && { got=1; break; }
    done
    [ -n "$got" ] || die "couldn't fetch it from $HUB: $(tail -n 3 "$said" | tr '\n' ' ')"
    # A copy counts only if it opens again with everything in it.
    list=$(unseal < "$tmp" | tar -tzf -) || die "the copy doesn't open again."
    for f in lynx_edge_config.json hub-key.pem hub-certs.pem browsers.json; do
        grep -q "/$f\$" <<<"$list" || die "the copy has no $f in it."
    done
    chmod 644 "$tmp"                    # it is encrypted, and whatever takes it on to the cloud must be able to read it
    mv -f "$tmp" "$new"
    howto; chmod 644 "$FOLDER/HOW TO RESTORE.txt"
    tidy
    echo "OK: $new ($(wc -c < "$new") bytes, $(grep -vc '/$' <<<"$list") files). Copies kept: $(ls "$FOLDER" | grep -c '^hub-.*\.enc$')."
}

tidy() {                                # only ever after a good copy, and only our own files
    local f d daily monthly
    daily=$(date -d "-$KEEP_DAYS days" +%F) monthly=$(date -d "-$KEEP_MONTHLY months" +%F)
    for f in "$FOLDER"/hub-????-??-??.tar.gz.enc "$FOLDER"/hub-????-??-??-????.tar.gz.enc; do   # the first kind: before the time was in the name
        [ -e "$f" ] || continue
        d=$(basename "$f"); d=${d#hub-}; d=${d:0:10}
        if [[ "$d" < "$daily" ]] && { [ "${d: -2}" != 01 ] || [[ "$d" < "$monthly" ]]; }; then rm -f "$f"; fi
    done
}

howto() {
    cat > "$FOLDER/HOW TO RESTORE.txt" <<'T'
Each file here, named by its date and time, is one copy of the hub's settings and Lynx Control's
keys, encrypted. You need the passphrase shown when the backup was set up.

On a Mac or Linux, in a new empty folder (it asks for the passphrase):

  openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in hub-DATE.tar.gz.enc | tar -xzf -

That gives lynx-edge/lynx_edge_config.json and .lynx-control. On the hub's
machine, with Lynx-Edge and Lynx Control installed as usual:

  sudo systemctl stop lynx-control lynx-edge
  put lynx_edge_config.json in ~/lynx-edge, and the .lynx-control folder in ~
  sudo systemctl start lynx-edge lynx-control

Receivers, members' codes and signed-in browsers then carry on as they were,
as long as the hub is still at the same address.
T
}

setup() {
    [ -n "${1:-}" ] && FOLDER="${1%/}"
    command -v ssh >/dev/null && command -v ssh-keygen >/dev/null || die "this machine has no ssh."
    echo x | openssl enc -aes-256-cbc -pbkdf2 -iter 1000 -pass pass:x >/dev/null 2>&1 || die "this machine's openssl is too old (1.1.1 or later is needed)."
    [ -d "$FOLDER" ] || die "make the shared folder first (Control Panel, Shared Folder, Create): $FOLDER"
    touch "$FOLDER/.try" 2>/dev/null && rm -f "$FOLDER/.try" || die "$(id -un) can't write to $FOLDER."
    mkdir -p "$HOME_DIR"; chmod 700 "$HOME_DIR"
    [ "$(readlink -f "$0")" = "$HOME_DIR/hub-backup.sh" ] || cp "$0" "$HOME_DIR/hub-backup.sh"
    printf 'HUB=%q PORT=%q FOLDER=%q\n' "$HUB" "$PORT" "$FOLDER" > "$CONF"
    [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N "" -C "lynx-backup" -f "$KEY"
    if [ ! -f "$PASS" ]; then
        # Letters and figures that can't be mistaken for each other: about 118 bits.
        (set +o pipefail; LC_ALL=C tr -dc 'abcdefghjkmnpqrstuvwxyz23456789' < /dev/urandom | head -c 24 | sed 's/.\{4\}/&-/g; s/-$//') > "$PASS"
    fi
    cat <<T

1. Keep this passphrase in your password manager. Without it the copies are
   no use to anybody, you included:

       $(cat "$PASS")

2. On the hub's machine, paste this one line:

mkdir -p -m 700 ~/.ssh && printf '\n%s\n' 'restrict,command="cd && tar -czf - .lynx-control lynx-edge*/lynx_edge_config.json" $(cat "$KEY.pub")' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys

T
    if ! { read -rp "Press Enter when both are done, and the first copy is taken: " < /dev/tty; } 2>/dev/null; then :; fi
    echo
    copy
    cat <<T

3. Control Panel, Task Scheduler, Create, Scheduled Task, User-defined script.
   User: $(id -un). Every day, at 03:40. The script to run:

       bash $HOME_DIR/hub-backup.sh

   Tick "Send run details by email", and "only when the script terminates
   abnormally", so that you hear only if it fails.
T
}

case "${1:-copy}" in
    copy)    copy;;
    setup)   setup "${2:-}";;
    restore) [ -f "${2:-}" ] || die "which copy? bash $0 restore FILE"
             d="$PWD/restored-$(basename "$2" .tar.gz.enc)"; mkdir "$d" || exit 1
             unseal < "$2" | tar -xzf - -C "$d" && echo "Unpacked into $d. It isn't encrypted now: delete it when you've finished.";;
    *)       die "setup, copy or restore?";;
esac
