#!/usr/bin/env bash
#
# hardened_arch-server v1.0
#
# Hardens a freshly installed Arch Linux VPS. Run it as root:
#
#   bash hardened_arch-serverv1.0.sh             asks a few questions, then does the rest on its own
#   bash hardened_arch-serverv1.0.sh --dry-run   changes nothing, only shows what it would do
#
# What it sets up:
#   - linux-hardened as the main kernel, linux-lts as the fallback
#   - kernel parameters, sysctl settings and kernel module restrictions
#   - an nftables firewall: only SSH is reachable, only a few system users can open connections
#   - unbound (local DNS resolver with DNSSEC) and chrony (authenticated time)
#   - hardened_malloc for every program, AppArmor, encrypted swap, Podman defaults
#   - an admin account with sudo, a daily update and security report
#   - helper commands: server-check, server-allow, server-malloc, server-undo
#
# What it leaves alone:
#   - The SSH server. sshd_config, SSH keys, password logins and root logins stay as they are.
#   - Mail, web, container and VPN services. They are installed later.
#   - The provider's control panel and your domain's DNS records.
#
# The settings follow GrapheneOS's servers (https://github.com/GrapheneOS/infrastructure) and
# secureblue's server image (https://github.com/secureblue/secureblue), adapted to a small VPS.
# Most of them become active with the reboot at the end.

set -Eeuo pipefail
export LC_ALL=C.UTF-8
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset TMOUT 2>/dev/null || true
umask 022

readonly VERSION="1.0 (2026-12-22)"

# --- Values you may want to change ---------------------------------------------------------------

readonly SWAP_SIZE_MIB=2048          # encrypted swap file
readonly LOG_MAX_DAYS=10             # how long the system journal is kept
readonly LOG_MAX_SIZE=1G
readonly IDLE_LOGOUT_SECONDS=300     # an idle shell closes after this time
readonly SSH_CONNECTIONS_PER_IP=4    # simultaneous SSH connections from one address
readonly CONNECTIONS_PER_IP=32       # the same for every other open TCP port

# hardened_malloc is the only package from the AUR. This is the reviewed commit of its build file:
# GrapheneOS's release 14 plus a two-line fix for GCC 16. This script never builds a newer one.
readonly MALLOC_COMMIT=04cacfc0312c90a5865e82d301a57991cd8b1b8c

# Kernel command line. Later entries win, so mitigations=auto overrides a provider's mitigations=off.
# shellcheck disable=SC2054
readonly KERNEL_PARAMS=(
    # Even root cannot read or change kernel memory, and only signed modules load.
    lockdown=confidentiality module.sig_enforce=1
    lsm=landlock,lockdown,yama,integrity,apparmor,bpf
    # Kernel memory: wipe it on use and on free, detect overflows, randomize the layout.
    slab_nomerge slab_debug=FZ init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1
    randomize_kstack_offset=on hash_pointers=always proc_mem.force_override=ptrace
    # CPU vulnerabilities.
    mitigations=auto pti=on spectre_v2=on spec_store_bypass_disable=on l1d_flush=on
    # Old interfaces that 64-bit programs do not need.
    vsyscall=none ia32_emulation=0 vdso32=0 fb_tunnels=none
    # Do not rely on the CPU or the bootloader alone for random numbers.
    random.trust_cpu=off random.trust_bootloader=off
    # No extra SSH socket towards the hypervisor.
    systemd.ssh_auto=no
    loglevel=3 quiet
)

# --- Paths and state -----------------------------------------------------------------------------

readonly STATE_DIR=/var/lib/server-hardening
readonly BACKUP_DIR=$STATE_DIR/backup
readonly MANIFEST=$BACKUP_DIR/manifest       # "old PATH" was saved, "new PATH" did not exist before
readonly UNIT_LIST=$BACKUP_DIR/units         # "UNIT STATE" before this script changed it
readonly CONF_DIR=/etc/server-hardening
readonly LOG_FILE=/var/log/server-hardening.log
readonly SWAP_FILE=/swapfile-encrypted

DRY_RUN=0
CURRENT_STEP="Start"
WARNINGS=()
BOOTLOADER=""
SSH_PORTS=()
INSTALL_LTS=1
INSTALL_PODMAN=1
INSTALL_MALLOC=1
NEW_HOSTNAME=""
ADMIN_USER=""
ADMIN_PASSWORD=""
ROOT_PASSWORD=""
LOCK_USERS=()
DROP_SUDO_RULES=()
DNS_ADDRESS=::1
LAST_COMMAND=""

# --- Small helpers -------------------------------------------------------------------------------

step() { CURRENT_STEP=$1; printf '\n\033[1m==> %s\033[0m\n' "$1"; }
info() { printf '    %s\n' "$*"; }
ok()   { printf '    \033[32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '    \033[33m[warning]\033[0m %s\n' "$*"; WARNINGS+=("$*"); }
die()  { printf '\n\033[31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

on_error() {
    local code=$? line=$1 command=$2
    if (( BASH_SUBSHELL )); then exit "$code"; fi    # the main shell reports it
    trap - ERR
    if [[ ${FUNCNAME[1]} == run ]]; then line=${BASH_LINENO[1]} command=$LAST_COMMAND; fi
    printf '\n\033[31m[error]\033[0m The step "%s" failed at line %s (exit code %s):\n        %s\n' \
        "$CURRENT_STEP" "$line" "$code" "$command" >&2
    if [[ -e $MANIFEST ]]; then
        printf '        Fix the cause and run the script again, or go back with: server-undo\n' >&2
        printf '        Full log: %s\n' "$LOG_FILE" >&2
    fi
    exit "$code"
}

# Runs a command, or only shows it with --dry-run.
run() {
    if (( DRY_RUN )); then
        printf '    would run:   %s\n' "$*"
        return 0
    fi
    LAST_COMMAND=$*
    "$@"
}

# Saves the original of a file once, so that server-undo can bring it back.
backup() {
    local path=$1
    if (( DRY_RUN )); then return 0; fi
    install -d -m 0700 "$STATE_DIR" "$BACKUP_DIR" "$BACKUP_DIR/files"
    touch "$MANIFEST"
    if grep -qxF -e "old $path" -e "new $path" "$MANIFEST"; then return 0; fi
    if [[ -e $path || -L $path ]]; then
        cp -a --parents -- "$path" "$BACKUP_DIR/files/"
        printf 'old %s\n' "$path" >>"$MANIFEST"
    else
        printf 'new %s\n' "$path" >>"$MANIFEST"
    fi
}

# write_file PATH [MODE] <content : saves the original, then replaces the file in one step.
write_file() {
    local path=$1 mode=${2:-0644} content
    content=$(cat; printf x)
    content=${content%x}
    if (( DRY_RUN )); then
        printf '    would write: %s (%s lines)\n' "$path" "$(printf '%s' "$content" | wc -l)"
        return 0
    fi
    backup "$path"
    mkdir -p -- "$(dirname -- "$path")"
    printf '%s' "$content" >"$path.tmp-hardening"
    chmod "$mode" "$path.tmp-hardening" 2>/dev/null || true    # a FAT boot partition has no modes
    mv -fT -- "$path.tmp-hardening" "$path"
}

unit_exists() { systemctl cat "$1" &>/dev/null; }

remember_unit() {
    local unit=$1 state
    if (( DRY_RUN )); then return 0; fi
    install -d -m 0700 "$STATE_DIR" "$BACKUP_DIR"
    touch "$UNIT_LIST"
    if grep -q "^$unit " "$UNIT_LIST"; then return 0; fi
    state=$(systemctl is-enabled "$unit" 2>/dev/null) || true
    printf '%s %s\n' "$unit" "${state:-missing}" >>"$UNIT_LIST"
}

enable_unit() { remember_unit "$1"; run systemctl --quiet enable "$1"; }

disable_unit() {
    if ! unit_exists "$1"; then return 0; fi
    remember_unit "$1"
    run systemctl --quiet disable "$1"
}

ask_yn() {  # ask_yn QUESTION y|n
    local question=$1 default=$2 answer hint='[y/N]'
    if [[ $default == y ]]; then hint='[Y/n]'; fi
    while true; do
        read -r -p "  $question $hint " answer || die "No answer received."
        case ${answer:-$default} in
            [Yy] | [Yy][Ee][Ss]) return 0 ;;
            [Nn] | [Nn][Oo]) return 1 ;;
            *) echo "  Please answer y or n." ;;
        esac
    done
}

ask_password() {  # ask_password LABEL may-be-empty(0|1)  -> REPLY_PASSWORD
    local LC_ALL=C label=$1 optional=$2 first second printable='^[ -~]+$'
    while true; do
        read -r -s -p "  $label: " first || die "No answer received."
        echo
        if [[ -z $first ]] && (( optional )); then REPLY_PASSWORD=""; return 0; fi
        if (( ${#first} < 10 )); then echo "  Use at least 10 characters."; continue; fi
        if [[ ! $first =~ $printable ]]; then
            echo "  Use only plain letters, digits and symbols, so it can be typed in the web console."
            continue
        fi
        read -r -s -p "  Repeat it: " second || die "No answer received."
        echo
        if [[ $first == "$second" ]]; then REPLY_PASSWORD=$first; return 0; fi
        echo "  The two entries differ."
    done
}

usage() {
    sed -n '3,26p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

parse_arguments() {
    while (( $# )); do
        case $1 in
            --dry-run) DRY_RUN=1 ;;
            --version) echo "hardened_arch-server $VERSION"; exit 0 ;;
            -h | --help) usage; exit 0 ;;
            *) die "Unknown option: $1 (try --help)" ;;
        esac
        shift
    done
}

# --- 1. Checks: stop before touching anything if this server is not suitable ---------------------

free_mib() { df --output=avail -BM -- "$1" | tail -n 1 | tr -dc '0-9'; }

has_internet() {
    local url code
    for url in https://geo.mirror.pkgbuild.com/ https://archlinux.org/; do
        code=$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "$url" 2>/dev/null) || true
        if [[ $code =~ ^[1-5][0-9][0-9]$ ]]; then return 0; fi
    done
    return 1
}

detect_bootloader() {
    local loader_info=/sys/firmware/efi/efivars/LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f folder
    if [[ -r $loader_info && $(tr -d '\0' <"$loader_info") == *systemd-boot* ]]; then
        BOOTLOADER=systemd-boot
        folder=$(bootctl --print-boot-path 2>/dev/null) || folder=/boot
        if [[ $folder != /boot ]]; then
            die "systemd-boot reads kernels from $folder, but Arch installs them in /boot. This layout is not supported."
        fi
    elif [[ -s /boot/grub/grub.cfg ]] && command -v grub-mkconfig >/dev/null; then
        BOOTLOADER=grub
    else
        die "No supported bootloader found. This script works with GRUB and systemd-boot."
    fi
}

# Every port the SSH server uses now, so that the firewall keeps all of them open.
detect_ssh_ports() {
    local ports
    ports=$({
        ss -Hltnp 2>/dev/null | awk '/"sshd"/ {sub(/.*:/, "", $4); print $4}'
        sshd -T 2>/dev/null | awk '$1 == "port" {print $2}'
        if [[ -n ${SSH_CONNECTION:-} ]]; then awk '{print $4}' <<<"$SSH_CONNECTION"; fi
    } | grep -E '^[0-9]+$' | sort -nu) || true
    mapfile -t SSH_PORTS < <(printf '%s\n' "${ports:-22}")
}

preflight() {
    step "Checking this server"
    if [[ $EUID -ne 0 ]]; then die "Run this script as root."; fi
    if [[ ! -t 0 ]]; then die "Save the script to a file and run it from a terminal, it asks questions."; fi
    if ! grep -qx 'ID=arch' /etc/os-release || ! command -v pacman >/dev/null; then die "This is not Arch Linux."; fi
    if [[ $(uname -m) != x86_64 ]]; then die "linux-hardened exists only for x86_64."; fi
    if [[ -d /run/archiso ]]; then die "This is the live installer. Run the script on the installed system."; fi
    if [[ ! -d /run/systemd/system ]]; then die "systemd is not running."; fi

    local virt
    virt=$(systemd-detect-virt --container) || true
    if [[ $virt != none ]]; then
        die "This server is a container ($virt). Its kernel belongs to the provider and cannot be hardened."
    fi
    virt=$(systemd-detect-virt --vm) || true
    ok "Arch Linux, virtual machine type: $virt"

    if [[ ! -d /usr/lib/modules/$(uname -r) ]]; then
        die "The running kernel $(uname -r) is not installed on this system. Reboot and try again.
        If this message comes back, the provider starts its own kernel: choose GRUB or
        \"boot from disk\" in the control panel first."
    fi
    detect_bootloader
    ok "Bootloader: $BOOTLOADER"

    local needed=4500 space
    if [[ ! -e $SWAP_FILE ]]; then needed=$(( needed + SWAP_SIZE_MIB )); fi
    space=$(free_mib /)
    if (( space < needed )); then die "Not enough disk space: $space MiB free, $needed MiB needed."; fi
    if mountpoint -q /boot && [[ ! -e /boot/vmlinuz-linux-hardened ]]; then
        space=$(free_mib /boot)
        if (( space < 80 )); then die "Not enough space in /boot: $space MiB free, 80 MiB needed."; fi
        if (( space < 170 )); then
            INSTALL_LTS=0
            warn "/boot is small ($space MiB free): the current kernel stays as the fallback instead of linux-lts."
        fi
    fi
    ok "Disk space"

    if ! has_internet; then die "No internet connection."; fi
    ok "Internet connection"

    local device
    device=$({ ip route show default; ip -6 route show default; } |
        awk '{for (i = 1; i < NF && !d; i++) if ($i == "dev") d = $(i + 1)} END {print d}')
    if [[ -z $device || ! -e /sys/class/net/$device/device ]]; then
        die "The internet connection does not run directly over a network card (${device:-no default route}).
        This script cannot save such network settings."
    fi
    ok "Network card: $device"

    detect_ssh_ports
    ok "SSH port: ${SSH_PORTS[*]}"
    if ! systemctl is-enabled --quiet sshd.service 2>/dev/null &&
       ! systemctl is-enabled --quiet sshd.socket 2>/dev/null; then
        warn "The SSH server is not set to start at boot. Check this before you reboot: systemctl enable sshd"
    fi
}

# --- 2. Questions: everything is asked here, the rest runs on its own ----------------------------

# Accounts and sudo rules that came with the provider's image.
find_leftovers() {
    local name uid home shell hash expires reason rule current=${SUDO_USER:-}
    if [[ -z $current ]]; then current=$(logname 2>/dev/null) || true; fi
    while IFS=: read -r name _ uid _ _ home shell <&3; do
        if (( uid < 1000 || uid >= 60000 )) || [[ $shell == */nologin || $shell == */false ]]; then continue; fi
        if [[ $name == "$ADMIN_USER" ]]; then continue; fi
        IFS=: read -r _ hash _ _ _ _ _ expires _ < <(getent shadow "$name") || true
        if [[ -n $expires ]] && (( expires * 86400 < EPOCHSECONDS )); then continue; fi    # locked already
        reason=""
        if [[ -n $hash && $hash != [!*]* ]]; then reason="has a password"; fi
        if [[ -s $home/.ssh/authorized_keys ]]; then reason="${reason:+$reason, }has an SSH key"; fi
        if [[ -z $reason ]]; then continue; fi
        if [[ $name == "$current" ]]; then
            info "You are logged in as \"$name\", so this account stays as it is."
        elif ask_yn "The account \"$name\" already exists ($reason). Lock it?" y; then
            LOCK_USERS+=("$name")
        fi
    done 3</etc/passwd
    while IFS= read -r rule <&3; do
        if ask_yn "$rule allows sudo without a password. Remove it?" y; then DROP_SUDO_RULES+=("$rule"); fi
    done 3< <(grep -lsE '^[^#]*NOPASSWD' /etc/sudoers.d/*)
    if grep -qsE '^[^#]*NOPASSWD' /etc/sudoers; then
        warn "/etc/sudoers has a rule for sudo without a password. Check it with: visudo"
    fi
}

ask_questions() {
    local answer current uid
    local label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
    step "Questions (Enter accepts the value in brackets)"

    current=$(cat /etc/hostname 2>/dev/null) || true
    while true; do
        read -r -p "  Server name, for example mail.example.com [${current:-server}]: " answer || die "No answer received."
        NEW_HOSTNAME=${answer:-${current:-server}}
        if [[ $NEW_HOSTNAME =~ ^$label(\.$label)*$ ]] && (( ${#NEW_HOSTNAME} <= 64 )); then break; fi
        echo "  Use letters, digits, dots and hyphens."
    done

    while true; do
        read -r -p "  Name of the admin account: " ADMIN_USER || die "No answer received."
        uid=$(id -u -- "$ADMIN_USER" 2>/dev/null) || uid=""
        if [[ ! $ADMIN_USER =~ ^[a-z_][a-z0-9_-]{0,30}$ ]]; then
            echo "  Use lowercase letters, digits, - and _, starting with a letter."
        elif [[ -n $uid ]] && (( uid < 1000 )); then
            echo "  \"$ADMIN_USER\" is a system account, choose another name."
        else
            break
        fi
    done

    if (( DRY_RUN )); then
        info "Dry run: passwords are not asked."
    else
        if [[ -n $uid && $(passwd -S "$ADMIN_USER" 2>/dev/null | awk '{print $2}') == P* ]]; then
            ask_password "New password for $ADMIN_USER (empty keeps the current one)" 1
        else
            ask_password "Password for $ADMIN_USER" 0
        fi
        ADMIN_PASSWORD=$REPLY_PASSWORD
        if [[ $(passwd -S root 2>/dev/null | awk '{print $2}') == P* ]]; then
            ask_password "New root password (empty keeps the current one)" 1
        else
            echo "  root has no password yet. The provider's web console needs one if SSH ever fails."
            ask_password "Password for root" 0
        fi
        ROOT_PASSWORD=$REPLY_PASSWORD
    fi

    if ! ask_yn "Install Podman for containers?" y; then INSTALL_PODMAN=0; fi
    if ! ask_yn "Install hardened_malloc (built from the AUR)?" y; then INSTALL_MALLOC=0; fi
    find_leftovers

    echo
    echo "  Server name:      $NEW_HOSTNAME"
    echo "  Admin account:    $ADMIN_USER"
    echo "  Kernel:           linux-hardened, fallback: $( (( INSTALL_LTS )) && echo linux-lts || echo 'current kernel')"
    echo "  Podman:           $( (( INSTALL_PODMAN )) && echo yes || echo no)"
    echo "  hardened_malloc:  $( (( INSTALL_MALLOC )) && echo yes || echo no)"
    echo "  Open to the internet after the reboot: SSH (port ${SSH_PORTS[*]})"
    echo "  SSH login settings stay exactly as they are."
    echo
    if ! ask_yn "Start?" y; then echo "  Nothing was changed."; exit 0; fi
}

start_logging() {
    if (( DRY_RUN )); then return 0; fi
    touch "$LOG_FILE"
    chmod 0600 "$LOG_FILE"
    # Keep going even if the SSH connection drops in the middle.
    trap '' HUP
    exec > >(tee -a --output-error=warn "$LOG_FILE") 2>&1
    printf '\n----- %s  hardened_arch-server %s -----\n' "$(date -u '+%F %T UTC')" "$VERSION"
}

# --- 3. Packages ---------------------------------------------------------------------------------

installed_version() { pacman -Q "$1" 2>/dev/null | awk '{print $2}'; }

# An upgrade deletes the running kernel's modules. Load what the later checks need before that.
load_modules_for_checks() {
    local module
    for module in nf_tables nft_ct nft_fib_inet nft_limit nft_reject_inet nft_synproxy nft_connlimit; do
        modprobe -q "$module" 2>/dev/null || true
    done
}

# GRUB's installed part has to match the menu that a newer version generates.
reinstall_grub() {
    local target disk id esp failed=0 save=$STATE_DIR/grub-before-upgrade
    local -a options
    info "GRUB was upgraded, installing the new version to the boot disk"
    if (( DRY_RUN )); then return 0; fi
    install -d -m 0700 "$STATE_DIR"
    if [[ -e $save ]]; then rm -rf -- "$save"; fi
    cp -a /boot/grub "$save"
    if [[ -d /sys/firmware/efi ]]; then
        target=x86_64-efi
        esp=$(bootctl --print-esp-path 2>/dev/null) || esp=$(findmnt -nro TARGET -t vfat | head -n 1)
        while IFS= read -r id; do
            options=(--target="$target" --efi-directory="$esp" --no-nvram)
            if [[ ${id^^} == BOOT ]]; then options+=(--removable); else options+=(--bootloader-id="$id"); fi
            grub-install "${options[@]}" || failed=1
        done < <(find "$esp/EFI" -maxdepth 2 -iname '*.efi' -exec grep -lq 'GRUB' {} \; -printf '%h\n' |
                 xargs -r -n 1 basename | sort -u)
    else
        target=i386-pc
        while IFS= read -r disk; do
            grub-install --target="$target" "$disk" || failed=1
        done < <(grub-probe --target=disk /boot/grub)
    fi
    if (( failed )); then
        rm -rf -- "/boot/grub/$target"
        cp -a "$save/$target" /boot/grub/
        warn "GRUB could not be reinstalled, the previous version stays in use."
    fi
}

install_packages() {
    local grub_before packages=(linux-hardened nftables unbound chrony sudo apparmor arch-audit)
    step "Updating the system and installing packages"
    if (( INSTALL_LTS )); then packages+=(linux-lts); fi
    if (( INSTALL_PODMAN )); then packages+=(podman crun netavark aardvark-dns); fi

    grub_before=$(installed_version grub)
    if (( ! DRY_RUN )); then load_modules_for_checks; fi
    if ! pacman-key --list-keys &>/dev/null; then
        run pacman-key --init
        run pacman-key --populate archlinux
    fi
    # The keyring first: an old image does not know the newest package signing keys.
    run pacman -Sy --noconfirm --needed archlinux-keyring
    run pacman -Su --noconfirm
    run pacman -S --noconfirm --needed "${packages[@]}"
    if [[ $BOOTLOADER == grub && $(installed_version grub) != "$grub_before" ]]; then reinstall_grub; fi
    ok "Packages"
}

# --- 4. Accounts and server name -----------------------------------------------------------------

setup_accounts() {
    local user rule
    step "Setting up accounts"
    backup /etc/hostname
    run hostnamectl hostname "$NEW_HOSTNAME"

    if id -u -- "$ADMIN_USER" &>/dev/null; then
        run usermod -aG wheel "$ADMIN_USER"
    else
        run useradd -m -G wheel -s /bin/bash "$ADMIN_USER"
    fi
    write_file /etc/sudoers.d/10-wheel 0440 <<'EOF'
# Members of the wheel group can run any command as root with their own password.
%wheel ALL=(ALL:ALL) ALL
EOF
    if (( ! DRY_RUN )); then
        if ! visudo -cq; then rm -f /etc/sudoers.d/10-wheel; die "The sudo configuration has an error."; fi
        # chpasswd reads the password from the pipe, so it never shows up in a file or process list.
        if [[ -n $ADMIN_PASSWORD ]]; then printf '%s:%s\n' "$ADMIN_USER" "$ADMIN_PASSWORD" | chpasswd; fi
        if [[ -n $ROOT_PASSWORD ]]; then printf 'root:%s\n' "$ROOT_PASSWORD" | chpasswd; fi
        ADMIN_PASSWORD="" ROOT_PASSWORD="" REPLY_PASSWORD=""
    fi

    for user in "${LOCK_USERS[@]}"; do
        # An expired account cannot log in in any way, its files and keys stay untouched.
        run usermod --lock --expiredate 1 "$user"
        if (( ! DRY_RUN )); then printf '%s\n' "$user" >>"$BACKUP_DIR/locked-users"; fi
    done
    for rule in "${DROP_SUDO_RULES[@]}"; do
        backup "$rule"
        run rm -f -- "$rule"
    done
    ok "Admin account $ADMIN_USER"
}

# --- 5. Network ----------------------------------------------------------------------------------

# Prints the current addresses and routes of an interface as a systemd-networkd file.
network_file() {
    local dev=$1 family address destination gateway rest mtu dhcp=no ra=no
    local -a addresses=() routes=()

    while read -r _ _ family address rest; do
        case "$family $rest " in
            "inet6 "*" dynamic "*) ra=yes ;;
            "inet "*" dynamic "*) dhcp=ipv4 ;;
            *) addresses+=("Address=$address") ;;
        esac
    done < <(ip -o address show dev "$dev" scope global)

    for family in 4 6; do
        # A DHCP server also sends the routes.
        if [[ $family == 4 && $dhcp == ipv4 ]]; then continue; fi
        while read -r destination rest; do
            case " $rest " in
                *" proto ra "*) ra=yes; continue ;;
                *" proto kernel "* | *" proto dhcp "*) continue ;;
            esac
            routes+=("" "[Route]")
            if [[ $destination != default ]]; then routes+=("Destination=$destination"); fi
            if [[ $rest =~ (^|[[:space:]])via\ (inet6\ )?([^[:space:]]+) ]]; then
                gateway=${BASH_REMATCH[3]}
                routes+=("Gateway=$gateway")
                # Many providers use a gateway outside of the server's own subnet.
                if [[ $gateway != fe80:* ]]; then routes+=("GatewayOnLink=yes"); fi
            elif [[ $family == 4 ]]; then
                routes+=("Scope=link")
            fi
        done < <(ip -"$family" route show dev "$dev")
    done

    mtu=$(cat "/sys/class/net/$dev/mtu")
    cat <<EOF
# The network settings this server had when hardened_arch-server ran.
[Match]
MACAddress=$(cat "/sys/class/net/$dev/address")
Type=ether
Kind=!*
EOF
    if (( mtu != 1500 )); then printf '\n[Link]\nMTUBytes=%s\n' "$mtu"; fi
    printf '\n[Network]\nDHCP=%s\nIPv6AcceptRA=%s\n' "$dhcp" "$ra"
    if (( ${#addresses[@]} )); then printf '%s\n' "${addresses[@]}"; fi
    if (( ${#routes[@]} )); then printf '%s\n' "${routes[@]}"; fi
    if [[ $dhcp == ipv4 ]]; then printf '\n[DHCPv4]\nClientIdentifier=mac\n'; fi
}

configure_network() {
    local path dev file unit
    local folder=/etc/systemd/network
    step "Making the network settings permanent"
    for path in /sys/class/net/*/device; do
        dev=$(basename "$(dirname "$path")")
        if [[ -z $(ip -o address show dev "$dev" scope global) ]]; then continue; fi
        file=$(networkctl --json=short status "$dev" 2>/dev/null | grep -oP '"NetworkFile":"\K[^"]+') || file=""
        if [[ -z $file ]]; then
            # Another program set up this interface, so its running settings are saved.
            file=$folder/20-$dev.network
            network_file "$dev" | write_file "$file"
        elif [[ $file == /run/* ]]; then
            write_file "$folder/${file##*/}" <"$file"
            file=$folder/${file##*/}
        fi
        ok "$dev: $file"
    done

    # systemd-networkd is the only program that sets up the network from now on.
    while read -r unit _; do disable_unit "$unit"; done < <(
        systemctl list-unit-files --no-legend --state=enabled \
            'NetworkManager*' 'dhcpcd*' 'dhclient*' 'netctl*' 'connman*' 'networking.service'
    )
    # The second one comes along with systemd-networkd, but only systemd-resolved needs it.
    remember_unit systemd-networkd-resolve-hook.socket
    enable_unit systemd-networkd.service
    disable_unit systemd-networkd-resolve-hook.socket
    if [[ -d /etc/cloud ]]; then
        # The provider's first-boot tool would write its own settings again.
        write_file /etc/cloud/cloud-init.disabled </dev/null
    fi
}

# --- 6. DNS and time -----------------------------------------------------------------------------

configure_dns() {
    local attempt working=0
    step "Setting up DNS with DNSSEC"
    if [[ $(ip -6 address show dev lo 2>/dev/null) != *::1/128* ]]; then DNS_ADDRESS=127.0.0.1; fi

    write_file /etc/unbound/unbound.conf <<EOF
# This server looks up names itself, starting at the DNS root servers, and checks their DNSSEC
# signatures. Only programs on this server can ask it.
server:
    interface: $DNS_ADDRESS
    trust-anchor-file: /etc/unbound/trusted-key.key
    prefetch: yes
    prefetch-key: yes
    hide-identity: yes
    hide-version: yes
    hide-trustanchor: yes
    harden-large-queries: yes
    infra-keep-probing: yes

    # Use all unprivileged ports, so that forged answers are harder to match.
    outgoing-port-permit: 1024-65535

    # A public name must not point into this server or a private network (DNS rebinding).
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: 169.254.0.0/16
    private-address: 127.0.0.0/8
    private-address: fd00::/8
    private-address: fe80::/10
    private-address: ::1/128
    private-address: ::ffff:0:0/96
EOF
    write_file /etc/systemd/system/unbound.service.d/50-restart.conf <<'EOF'
[Service]
Restart=always
RestartSec=2s
EOF
    enable_unit unbound.service

    if (( ! DRY_RUN )); then
        systemctl daemon-reload
        unbound-checkconf >/dev/null
        systemctl restart unbound.service || true
        for attempt in 1 2 3 4 5; do
            if [[ $(drill -D archlinux.org "@$DNS_ADDRESS" 2>/dev/null) == *"rcode: NOERROR"* ]]; then
                working=1
                break
            fi
            sleep "$attempt"
        done
        if (( ! working )); then
            systemctl --quiet disable --now unbound.service
            warn "unbound gets no answers from the internet, so the provider's DNS servers stay in use."
            return 0
        fi
    fi
    write_file /etc/resolv.conf <<EOF
nameserver $DNS_ADDRESS
options edns0 trust-ad
EOF
    disable_unit systemd-resolved.service
    ok "DNS"
}

configure_time() {
    step "Setting up authenticated time"
    write_file /etc/chrony.conf <<'EOF'
# Time servers with NTS: their answers are authenticated and cannot be forged on the way.
server time.cloudflare.com iburst nts
server ntppool1.time.nl iburst nts
server nts.netnod.se iburst nts
server ptbtime1.ptb.de iburst nts
server time.dfm.dk iburst nts
server time.cifelli.xyz iburst nts

# At least three of them have to agree.
minsources 3
authselectmode require

driftfile /var/lib/chrony/drift
dumpdir /var/lib/chrony
ntsdumpdir /var/lib/chrony
leapseclist /usr/share/zoneinfo/leap-seconds.list
makestep 1.0 3
rtconutc
rtcsync

# No remote control and no client log.
cmdport 0
noclientlog
EOF
    # -F1: chronyd can only use the system calls it needs. -r: remember the servers after a restart.
    printf 'OPTIONS="-F1 -r"\n' | write_file /etc/sysconfig/chronyd
    write_file /etc/systemd/system/chronyd.service.d/50-restart.conf <<'EOF'
[Service]
Restart=always
RestartSec=2s
EOF
    disable_unit systemd-timesyncd.service
    enable_unit chronyd.service
    run systemctl daemon-reload
    run systemctl restart chronyd.service
    ok "Time"
}

# --- 7. Firewall ---------------------------------------------------------------------------------

configure_firewall() {
    local dev port user unit mtu mss=1440
    local -a users=(root systemd-network alpm unbound chrony)
    step "Setting up the firewall"
    # Only if unbound could not be used: then this service still looks up the names.
    if systemctl is-enabled --quiet systemd-resolved.service 2>/dev/null; then users+=(systemd-resolve); fi

    # The packet size that synproxy announces has to fit the smallest network interface.
    for dev in /sys/class/net/*/device; do
        mtu=$(cat "${dev%/device}/mtu")
        if (( mtu - 60 < mss )); then mss=$(( mtu - 60 )); fi
    done

    write_file /etc/nftables.conf <<EOF
#!/usr/bin/nft -f
#
# Only the open ports can be reached from the internet, and only the listed users can open
# connections to it. Both lists are in $CONF_DIR/firewall.d, change them with server-allow.
#
# Based on the firewall of GrapheneOS's servers.

table inet filter
delete table inet filter

table inet filter {
    set ssh_ports { type inet_service; }
    set tcp_open { type inet_service; }
    set udp_open { type inet_service; }
    set internet_users { typeof meta skuid; }

    # Connections per client. An IPv6 client is a whole /64 network.
    set ssh_clients4 { type ipv4_addr; flags dynamic; }
    set ssh_clients6 { type ipv6_addr; flags dynamic; }
    set other_clients4 { type ipv4_addr; flags dynamic; }
    set other_clients6 { type ipv6_addr; flags dynamic; }

    # --- Packets that arrive, before anything else sees them

    chain prerouting {
        type filter hook prerouting priority raw; policy drop;

        iif lo accept

        # Forged source address: an answer would leave through a different interface.
        fib saddr . iif oif missing counter drop

        iifname "podman*" accept

        # An address that does not belong to this interface.
        fib daddr . iif type != { local, broadcast, multicast } counter drop

        # SYN flood: connections beyond this rate go through synproxy, which needs no memory for them.
        tcp dport @tcp_open tcp flags syn limit rate over 1024/second burst 1024 packets counter notrack accept

        icmp type echo-request notrack accept
        icmpv6 type echo-request notrack accept
        icmpv6 type nd-redirect counter drop
        icmp type { echo-reply, destination-unreachable, time-exceeded, parameter-problem } accept
        meta l4proto { tcp, udp, ipv6-icmp } accept
    }

    # --- Packets for this server

    chain input {
        type filter hook input priority filter; policy drop;

        # synproxy passes its connections on over "lo", with the address of the client.
        iif lo tcp dport @tcp_open ct state new fib saddr type != local goto new_connection
        iif lo accept
        iifname "podman*" goto from_containers

        ct state { established, related } accept
        tcp dport @tcp_open goto open_port
        ct state vmap { untracked : accept, invalid : drop }
        udp dport @udp_open accept

        # Answers from the provider's DHCP server.
        udp sport 67 udp dport 68 accept
        ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept
    }

    # Containers can ask the DNS server of their own network and nothing else on this server.
    chain from_containers {
        ct state vmap { established : accept, related : accept, untracked : accept, invalid : drop }
        meta l4proto { tcp, udp } th dport 53 fib daddr . iif type local accept
        counter goto refuse
    }

    chain open_port {
        ct state new goto new_connection
        # What is left are the first two packets of a connection that synproxy handles.
        synproxy mss $mss wscale 7 timestamp sack-perm
    }

    # Limits how many connections a client can have at the same time.
    chain new_connection {
        tcp dport @ssh_ports add @ssh_clients4 { ip saddr ct count over $SSH_CONNECTIONS_PER_IP } counter reject with tcp reset
        tcp dport @ssh_ports add @ssh_clients6 { ip6 saddr and ffff:ffff:ffff:ffff:: ct count over $SSH_CONNECTIONS_PER_IP } counter reject with tcp reset
        tcp dport != @ssh_ports add @other_clients4 { ip saddr ct count over $CONNECTIONS_PER_IP } counter reject with tcp reset
        tcp dport != @ssh_ports add @other_clients6 { ip6 saddr and ffff:ffff:ffff:ffff:: ct count over $CONNECTIONS_PER_IP } counter reject with tcp reset
        accept
    }

    # --- Packets from and to containers

    chain forward {
        type filter hook forward priority filter; policy drop;

        ct state vmap { established : accept, related : accept, invalid : drop }
        iifname "podman*" goto containers_out

        # A published container port can be reached only if server-allow opened it too.
        oifname "podman*" ct status dnat meta l4proto tcp ct original proto-dst @tcp_open accept
        oifname "podman*" ct status dnat meta l4proto udp ct original proto-dst @udp_open accept
    }

    # Containers can reach the internet, but no private network and no mail server.
    chain containers_out {
        ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 } counter goto refuse
        ip6 daddr { ::/8, fc00::/7, fe80::/10, ff00::/8 } counter goto refuse
        tcp dport 25 counter goto refuse
        oifname != "podman*" accept
    }

    # --- Packets that leave this server

    chain output {
        type filter hook output priority filter; policy accept;

        ct state { established, related } accept
        oifname "lo" accept
        oifname "podman*" accept
        meta skuid != @internet_users counter goto refuse
    }

    chain refuse {
        meta l4proto tcp reject with tcp reset
        reject
    }
}

include "$CONF_DIR/firewall.d/*.nft"
EOF

    # server-allow edits this list. A second run of this script keeps it.
    if [[ ! -e $CONF_DIR/firewall.d/allowed.nft ]]; then
        {
            echo "# The lists of the firewall. Change them with server-allow."
            for port in "${SSH_PORTS[@]}"; do
                echo "add element inet filter ssh_ports { $port }; add element inet filter tcp_open { $port }"
            done
            for user in "${users[@]}"; do
                echo "add element inet filter internet_users { $(id -u "$user" 2>/dev/null || echo "$user") } # $user"
            done
        } | write_file "$CONF_DIR/firewall.d/allowed.nft"
    fi

    # If the rules above ever have an error, this keeps everything closed except SSH.
    write_file "$CONF_DIR/firewall-fallback.nft" <<EOF
table inet filter
delete table inet filter
table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;
        iif lo accept
        ct state { established, related } accept
        meta l4proto { icmp, ipv6-icmp } accept
        ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept
        tcp dport { $(IFS=,; echo "${SSH_PORTS[*]}") } accept
    }
}
EOF
    write_file /etc/systemd/system/nftables.service.d/50-fallback.conf <<EOF
[Service]
ExecStart=
ExecStart=/bin/sh -c 'nft -f /etc/nftables.conf || { nft -f $CONF_DIR/firewall-fallback.nft; exit 1; }'
EOF

    if (( ! DRY_RUN )); then
        nft -c -f /etc/nftables.conf
        nft -c -f "$CONF_DIR/firewall-fallback.nft"
    fi
    for unit in ufw.service firewalld.service iptables.service ip6tables.service; do disable_unit "$unit"; done
    enable_unit nftables.service
    ok "Firewall, active after the reboot"
}

# --- 8. Kernel settings and modules --------------------------------------------------------------

# GrapheneOS's list of drivers that a virtual server does not need. This runs before the new
# kernels are installed, so that their boot images already follow it.
block_unused_drivers() {
    local module list=""
    step "Blocking drivers that a virtual server does not need"
    if [[ $(systemd-detect-virt --vm || true) == none ]]; then info "Not a virtual server, skipped."; return 0; fi
    for module in ata_generic ata_piix cfg80211 floppy intel_agp intel_rapl_common intel_rapl_msr ip_tables \
                  joydev kvm_amd kvm_intel mac_hid mousedev pata_acpi pcspkr psmouse qemu_fw_cfg rapl \
                  serio_raw snd_hda_intel snd_intel8x0 sr_mod virtio_balloon virtio_console \
                  vmw_vsock_virtio_transport vmw_vsock_vmci_transport vsock_loopback; do
        # Keep a driver that is in use right now, for example for the disk or the provider's agent.
        if awk -v m="$module" '$1 == m && $3 > 0 {used = 1} END {exit !used}' /proc/modules; then
            info "$module is in use and stays."
        elif [[ $module == virtio_console && $(cat /proc/cmdline) == *console=hvc* ]]; then
            info "$module is the server's console and stays."
        else
            list+="blacklist $module"$'\n'
        fi
    done
    printf '%s' "$list" | write_file /etc/modprobe.d/50-hardening.conf
}

configure_kernel_settings() {
    local dir name kernel module list=""
    local -a kernels=() modules
    step "Tightening kernel settings"

    write_file /etc/sysctl.d/90-hardening.conf <<'EOF'
# A "-" in front means: ignore this line if the kernel does not have the setting.

# --- Hide information that helps an attacker
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.printk = 3 3 3 3
kernel.perf_event_paranoid = 3

# --- Close interfaces that normal programs do not need
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
-kernel.unprivileged_userns_clone = 0
-kernel.io_uring_disabled = 2
-kernel.kexec_load_disabled = 1
kernel.sysrq = 0
kernel.yama.ptrace_scope = 2
-vm.unprivileged_userfaultfd = 0
-crypto.af_alg_restrict = 2
dev.tty.ldisc_autoload = 0
-dev.tty.legacy_tiocsti = 0
-fs.binfmt_misc.status = 0
-net.mptcp.enabled = 0

# --- Make memory addresses harder to guess and data harder to run
kernel.randomize_va_space = 2
vm.mmap_rnd_bits = 32
-vm.mmap_rnd_compat_bits = 16
vm.mmap_min_addr = 65536
vm.memfd_noexec = 1
# hardened_malloc needs many small memory areas.
vm.max_map_count = 1048576

# --- Restart after a kernel error, and never write memory contents to disk
kernel.panic_on_oops = 1
kernel.panic = -1
kernel.core_pattern = |/bin/false
fs.suid_dumpable = 0

# --- Links and files in shared folders such as /tmp
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2

# --- Ignore packets that try to change routes
net.ipv4.conf.*.accept_redirects = 0
net.ipv4.conf.*.send_redirects = 0
net.ipv4.conf.*.accept_source_route = 0
net.ipv4.conf.*.shared_media = 0
net.ipv4.conf.*.arp_ignore = 1
net.ipv6.conf.*.accept_redirects = 0
net.ipv6.conf.*.accept_source_route = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

# --- Forget half-open and dead connections sooner
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv4.tcp_fin_timeout = 30
net.ipv4.tcp_syn_retries = 4
net.ipv4.tcp_synack_retries = 3
net.ipv4.tcp_retries2 = 8
net.ipv4.tcp_orphan_retries = 6
net.netfilter.nf_conntrack_tcp_timeout_established = 1800
net.netfilter.nf_conntrack_tcp_timeout_syn_sent = 31
net.netfilter.nf_conntrack_tcp_timeout_syn_recv = 15
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 60
net.netfilter.nf_conntrack_udp_timeout = 15
net.netfilter.nf_conntrack_expect_max = 1
# Keeps idle SSH sessions in the firewall's list, it forgets a connection after 30 minutes.
net.ipv4.tcp_keepalive_time = 900

# --- Needed by the firewall's synproxy (this buffer size belongs to its "wscale 7")
net.netfilter.nf_conntrack_tcp_loose = 0
net.ipv4.tcp_rmem = 4096 131072 6291456
EOF

    write_file /etc/sysctl.d/99-no-module-autoload.conf <<'EOF'
# The kernel no longer loads modules on its own, for example when a program asks for a rarely used
# network protocol. What this server needs is loaded at boot, see /etc/modules-load.d.
# Add a module with: server-allow module NAME
kernel.modprobe =
EOF

    # Firewall, encrypted swap and WireGuard.
    modules=(nf_tables nft_ct nft_fib_inet nft_limit nft_reject_inet nft_synproxy nft_connlimit \
             loop dm_crypt xts ecb wireguard)
    if grep -qw aes /proc/cpuinfo; then modules+=(aesni_intel); fi
    if (( INSTALL_PODMAN )); then
        modules+=(overlay bridge veth nft_chain_nat nft_nat nft_masq nf_conntrack_netlink)
    fi
    # File systems that are in use, with the character sets that a FAT boot partition needs.
    while read -r name; do modules+=("$name"); done < <(
        findmnt -rno FSTYPE -t ext4,xfs,btrfs,f2fs,vfat | sort -u
        awk '/^nls_/ {print $1}' /proc/modules
    )
    for dir in /usr/lib/modules/*/; do
        if [[ $(cat "$dir/pkgbase" 2>/dev/null) =~ ^linux-(hardened|lts)$ ]]; then kernels+=("$(basename "$dir")"); fi
    done
    for module in "${modules[@]}"; do
        for kernel in "${kernels[@]}"; do
            if ! modinfo -k "$kernel" "$module" &>/dev/null; then
                warn "The kernel $kernel has no module named $module."
                continue 2
            fi
        done
        list+="$module"$'\n'
    done
    printf '%s' "$list" | write_file /etc/modules-load.d/50-hardening.conf
    ok "Kernel settings, active after the reboot"
}

# --- 9. System services --------------------------------------------------------------------------

configure_system() {
    local unit
    step "Tightening system services"
    write_file /etc/systemd/system.conf.d/50-hardening.conf <<'EOF'
[Manager]
# Services cannot use 32-bit system calls.
SystemCallArchitectures=native
# Restart the server if systemd crashes.
CrashAction=reboot
EOF
    write_file /etc/systemd/journald.conf.d/50-hardening.conf <<EOF
[Journal]
Storage=persistent
SystemMaxUse=$LOG_MAX_SIZE
MaxRetentionSec=${LOG_MAX_DAYS}day
MaxFileSec=1day
ForwardToWall=no
EOF
    write_file /etc/systemd/system/-.slice.d/50-oomd.conf <<'EOF'
# When memory and swap are full, systemd-oomd stops the program that fills them.
[Slice]
ManagedOOMSwap=kill
EOF
    write_file /etc/profile.d/idle-logout.sh <<EOF
# Close a shell that waits for input for this many seconds. "unset TMOUT" turns it off for one session.
export TMOUT=$IDLE_LOGOUT_SECONDS
EOF
    for unit in systemd-nsresourced.socket systemd-mountfsd.socket remote-fs.target; do disable_unit "$unit"; done
    enable_unit apparmor.service
    enable_unit systemd-oomd.service
    ok "System services"
}

# --- 10. Encrypted swap --------------------------------------------------------------------------

configure_swap() {
    local file=$SWAP_FILE size=$(( SWAP_SIZE_MIB * 1024 * 1024 ))
    step "Setting up encrypted swap"
    if [[ $(stat -c %s "$file" 2>/dev/null) != "$size" ]]; then
        backup "$file"
        run rm -f -- "$file"
        run install -m 0600 /dev/null "$file"
        if [[ $(findmnt -nro FSTYPE -T /) == btrfs ]]; then run chattr +C "$file"; fi
        run dd if=/dev/zero of="$file" bs=1M count="$SWAP_SIZE_MIB" conv=fsync status=none
    fi
    # A new random key at every boot: what was in the swap cannot be read afterwards.
    {
        grep -v '^swap[[:space:]]' /etc/crypttab 2>/dev/null || true
        echo "swap $file /dev/random swap,cipher=aes-xts-plain64,size=512,sector-size=4096,no-read-workqueue,no-write-workqueue,nofail"
    } | write_file /etc/crypttab 0600
    # Older swap entries are not encrypted, so they are commented out.
    {
        if [[ -e /etc/fstab ]]; then
            sed -E '\|^/dev/mapper/swap[[:space:]]|d
                    s/^([^#[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+swap([[:space:]].*)?)$/#\1/' /etc/fstab
        fi
        echo "/dev/mapper/swap none swap defaults,nofail 0 0"
    } | write_file /etc/fstab
    # systemd sometimes misses that the swap area is ready, this tells it again.
    write_file /etc/systemd/system/systemd-cryptsetup@swap.service.d/50-udev.conf <<'EOF'
[Service]
ExecStartPost=/usr/bin/udevadm trigger /dev/mapper/%i
EOF
    ok "Encrypted swap, $SWAP_SIZE_MIB MiB"
}

# --- 11. Podman ----------------------------------------------------------------------------------

configure_podman() {
    local file
    if (( ! INSTALL_PODMAN )); then return 0; fi
    step "Setting up Podman"
    write_file /etc/containers/containers.conf.d/50-hardening.conf <<'EOF'
[containers]
# Every container gets its own range of user IDs that own nothing on this server. root inside a
# container is an unprivileged user outside of it.
userns = "auto"
EOF
    # The ID ranges for that.
    for file in /etc/subuid /etc/subgid; do
        {
            grep -v '^containers:' "$file" 2>/dev/null || true
            echo "containers:2147483647:2147483648"
        } | write_file "$file"
    done
    # The default network with its DNS server turned on. It asks unbound, without it Podman would
    # send the containers to Google's DNS servers.
    write_file /etc/containers/networks/podman.json <<'EOF'
{
    "name": "podman",
    "id": "2f259bab93aaaaa2542ba43ef33eb990d0999ee1b9924b557b7be53c0b7a1bb9",
    "driver": "bridge",
    "network_interface": "podman0",
    "created": "2026-12-22T00:00:00Z",
    "subnets": [ { "subnet": "10.88.0.0/16", "gateway": "10.88.0.1" } ],
    "ipv6_enabled": false,
    "internal": false,
    "dns_enabled": true,
    "ipam_options": { "driver": "host-local" }
}
EOF
    write_file /etc/systemd/network/05-containers.network <<'EOF'
# Podman sets up its own interfaces.
[Match]
Name=podman* veth*

[Link]
Unmanaged=yes
EOF
    ok "Podman"
}

# --- 12. Commands that stay on the server --------------------------------------------------------

install_helpers() {
    step "Installing the helper commands"
    write_file "$CONF_DIR/empty" </dev/null

    write_file /usr/local/bin/server-allow 0755 <<'SCRIPT'
#!/usr/bin/env bash
#
# Shows and changes what the firewall and the kernel allow.
#
#   server-allow                    show what is allowed
#   server-allow port 443/tcp       let the internet reach this port (tcp or udp)
#   server-allow ssh 2222           the same for an SSH port, with a lower limit per client
#   server-allow internet USER      let the programs of this user open connections to the internet
#   server-allow module NAME        load this kernel module now and at every boot
#
# "remove" takes it back, for example: server-allow remove port 443/tcp

set -euo pipefail
if (( EUID != 0 )); then exec sudo -- "$0" "$@"; fi

readonly RULES=/etc/server-hardening/firewall.d/allowed.nft
readonly FALLBACK=/etc/server-hardening/firewall-fallback.nft
readonly MODULES=/etc/modules-load.d/60-server-allow.conf

die() { printf '%s\n' "$*" >&2; exit 1; }
usage() { sed -n '3,11p' "$0" | sed 's/^# \{0,1\}//'; exit "$1"; }

show() {
    echo "The internet can reach these ports:"
    awk '/ssh_ports/ {print "  " $7 "/tcp  SSH"; next}
         /tcp_open/  {print "  " $7 "/tcp"}
         /udp_open/  {print "  " $7 "/udp"}' "$RULES"
    echo "Programs of these users can open connections to the internet:"
    sed -n 's/^.*internet_users.*# /  /p' "$RULES"
    if [[ -s $MODULES ]]; then
        echo "These kernel modules are loaded in addition:"
        sed 's/^/  /' "$MODULES"
    fi
}

# Puts new content into the list of the firewall, or keeps the old one if it has an error.
apply() {
    local old ports
    old=$(cat "$RULES")
    printf '%s\n' "$1" >"$RULES"
    if ! nft -c -f /etc/nftables.conf; then
        printf '%s\n' "$old" >"$RULES"
        die "The firewall does not accept this. Nothing was changed."
    fi
    # The fallback rules have to keep the same SSH ports open.
    ports=$(awk '/ssh_ports/ {print $7}' "$RULES" | paste -sd ,)
    sed -i "s/tcp dport { .* } accept/tcp dport { $ports } accept/" "$FALLBACK"
    if [[ $(nft list tables) == *"table inet filter"* ]]; then
        nft -f /etc/nftables.conf
    else
        echo "This becomes active when the firewall starts with the next reboot."
    fi
}

action=add
if [[ ${1:-} == remove ]]; then
    action=remove
    shift
    if (( $# != 2 )); then usage 1; fi
fi
case $# in
    0) show; exit ;;
    1) if [[ $1 == -h || $1 == --help ]]; then usage 0; else usage 1; fi ;;
    2) kind=$1 value=$2 ;;
    *) usage 1 ;;
esac

if [[ $kind == module ]]; then
    touch "$MODULES"
    others=$(grep -vxF -- "$value" "$MODULES" || true)
    if [[ $action == add ]]; then
        modprobe -- "$value" || die "The kernel could not load \"$value\"."
        others+=${others:+$'\n'}$value
    elif ! grep -qxF -- "$value" "$MODULES"; then
        die "$value is not in the list."
    fi
    printf '%s' "${others:+$others$'\n'}" >"$MODULES"
    if [[ $action == remove ]]; then echo "$value stays loaded until the next reboot."; fi
    exit
fi

case $kind in
    ssh)
        if [[ ! $value =~ ^[1-9][0-9]{0,4}$ ]] || (( value > 65535 )); then die "\"$value\" is not a port number."; fi
        line="add element inet filter ssh_ports { $value }; add element inet filter tcp_open { $value }"
        ;;
    port)
        if [[ ! $value =~ ^([1-9][0-9]{0,4})/(tcp|udp)$ ]] || (( BASH_REMATCH[1] > 65535 )); then
            die "Write the port like this: 443/tcp or 51820/udp"
        fi
        line="add element inet filter ${BASH_REMATCH[2]}_open { ${BASH_REMATCH[1]} }"
        if grep -q "ssh_ports { ${BASH_REMATCH[1]} }" "$RULES"; then
            die "${BASH_REMATCH[1]} is an SSH port. Use: server-allow $([[ $action == remove ]] && echo 'remove ')ssh ${BASH_REMATCH[1]}"
        fi
        ;;
    internet)
        # The number is stored because an unknown name would stop the whole firewall from loading.
        uid=$(id -u -- "$value" 2>/dev/null) || uid=$(sed -n "s/^.*internet_users { \([0-9]*\) } # $value\$/\1/p" "$RULES")
        if [[ -z $uid ]]; then die "There is no user named $value."; fi
        line="add element inet filter internet_users { $uid } # $value"
        ;;
    *) usage 1 ;;
esac

if [[ $action == add ]]; then
    if grep -qxF -- "$line" "$RULES"; then echo "$value is already allowed."; exit; fi
    apply "$(cat "$RULES")"$'\n'"$line"
else
    if ! grep -qxF -- "$line" "$RULES"; then die "$value is not in the list."; fi
    if [[ $kind == ssh ]]; then
        # Do not lock the last door: sshd has to listen on another allowed SSH port.
        listening=$(ss -Hltn | awk '{sub(/.*:/, "", $4); print $4}')
        rest=$(awk '/ssh_ports/ {print $7}' "$RULES" | grep -vxF -- "$value" || true)
        if [[ -z $rest ]] || ! grep -qxF -- "$rest" <<<"$listening"; then
            die "The SSH server does not listen on another allowed port, so you would lock yourself out."
        fi
    fi
    apply "$(grep -vxF -- "$line" "$RULES")"
fi
echo "Done."
SCRIPT

    write_file /usr/local/bin/server-malloc 0755 <<'SCRIPT'
#!/usr/bin/env bash
#
# hardened_malloc replaces the memory allocator of every program on this server. Many memory bugs
# that an attacker could use only cause a crash with it.
#
#   server-malloc                   show its version and the services that run without it
#   server-malloc off SERVICE       run a service without it, if the two do not work together
#   server-malloc on SERVICE        take that back
#   server-malloc update            build the newest version from the AUR, after you saw what changed

set -euo pipefail
if (( EUID != 0 )); then exec sudo -- "$0" "$@"; fi

readonly CONF=/etc/server-hardening
readonly LIBRARY=/usr/lib/libhardened_malloc.so
readonly WORK=/var/cache/server-hardening
readonly SOURCE=$WORK/build/hardened_malloc
readonly DROP_IN=50-no-hardened-malloc.conf

die() { printf '%s\n' "$*" >&2; exit 1; }
usage() { sed -n '3,9p' "$0" | sed 's/^# \{0,1\}//'; exit "$1"; }

# Downloads and builds as a user without rights, which the firewall lets out to the internet.
as_builder() { runuser -u alpm -- env -i HOME="$WORK/build" PATH=/usr/bin LANG=C.UTF-8 "$@"; }

# Installs the build tools and downloads the build file. The tools are removed again at the end.
prepare() {
    local tool
    tools=()
    for tool in base-devel git; do
        if ! pacman -Q "$tool" &>/dev/null; then tools+=("$tool"); fi
    done
    trap clean_up EXIT
    pacman -S --noconfirm --needed --asdeps base-devel git
    install -d -m 0755 "$WORK"
    cd "$WORK"
    rm -rf -- "$WORK/build"
    install -d -m 0755 -o alpm -g alpm "$WORK/build"
    # The second address is Arch's own mirror of the AUR, for when the AUR is down.
    as_builder git clone --quiet https://aur.archlinux.org/hardened_malloc.git "$SOURCE" ||
        as_builder git clone --quiet --single-branch --branch hardened_malloc https://github.com/archlinux/aur.git "$SOURCE"
}

clean_up() {
    if (( ${#tools[@]} )); then pacman -Rns --noconfirm "${tools[@]}" >/dev/null || true; fi
    rm -rf -- "$WORK/build"
}

# The programs that keep the server running and reachable have to work with a new version.
test_library() {
    local command output
    for command in "bash -c true" "/usr/lib/systemd/systemd --version" "systemctl --version" "sshd -V" "sudo -V" \
                   "pacman -V" "ip -V" "nft --version" "unbound -V" "chronyd --version" "podman --version"; do
        if ! $command &>/dev/null; then continue; fi
        if ! output=$(LD_PRELOAD=$1 $command 2>&1) || [[ $output == *"cannot be preloaded"* ]]; then
            die "\"$command\" does not work with this version of hardened_malloc. It was not installed."
        fi
    done
}

build() {
    local commit=$1 package
    as_builder git -C "$SOURCE" checkout --quiet --detach "$commit"
    # CONFIG_NATIVE=false: use no special instructions of this CPU, the provider may move the server
    # to another model.
    as_builder bash -c 'cd "$1" && MAKEFLAGS="CONFIG_NATIVE=false -j$(nproc)" makepkg --nocheck --noconfirm' _ "$SOURCE"
    test_library "$SOURCE/pkg/hardened_malloc$LIBRARY"
    package=$(as_builder bash -c 'cd "$1" && makepkg --packagelist' _ "$SOURCE" | grep -v -- '-debug-')
    pacman -U --noconfirm "$package"
    echo "$commit" >"$CONF/malloc-commit"
    echo "$LIBRARY" >/etc/ld.so.preload
}

# Prints the version in the AUR if it is newer than the installed one.
newer_version() {
    local installed newest
    installed=$(pacman -Q hardened_malloc)
    newest=$(curl -fsS --max-time 20 'https://aur.archlinux.org/rpc/v5/info?arg%5B%5D=hardened_malloc' |
        grep -oP '"Version":"\K[^"]+')
    if (( $(vercmp "$newest" "${installed#* }") > 0 )); then echo "$newest"; fi
}

update() {
    local old new answer
    new=$(newer_version) || die "The AUR could not be reached."
    if [[ -z $new ]]; then echo "hardened_malloc is up to date."; return; fi
    old=$(cat "$CONF/malloc-commit")
    prepare
    new=$(as_builder git -C "$SOURCE" rev-parse HEAD)
    printf '\nWhat changed in the build file since the installed version:\n\n'
    as_builder git -C "$SOURCE" --no-pager diff "$old" "$new" -- . ':!.SRCINFO' | cat -v
    echo
    read -r -p "Build and install this version? [y/N] " answer
    if [[ $answer != [Yy]* ]]; then return; fi
    build "$new"
    echo "Done. Running programs use the new version after the next reboot."
}

status() {
    local maps file using=0
    pacman -Q hardened_malloc
    if ! grep -qsF "$LIBRARY" /etc/ld.so.preload; then echo "It is turned off."; return; fi
    for maps in /proc/[0-9]*/maps; do
        if grep -qs libhardened_malloc "$maps"; then using=$(( using + 1 )); fi
    done
    echo "$using running programs use it."
    for file in /etc/systemd/system/*.service.d/"$DROP_IN"; do
        if [[ -e $file ]]; then echo "Turned off for: $(basename "$(dirname "$file")" .d)"; fi
    done
}

# Hides the file that loads hardened_malloc from one service.
switch() {
    local service=${2%.service}.service dir
    if ! systemctl cat "$service" &>/dev/null; then die "There is no service named $2."; fi
    dir=/etc/systemd/system/$service.d
    if [[ $1 == off ]]; then
        mkdir -p "$dir"
        printf '[Service]\nBindReadOnlyPaths=%s/empty:/etc/ld.so.preload\n' "$CONF" >"$dir/$DROP_IN"
    else
        rm -f -- "$dir/$DROP_IN"
    fi
    systemctl daemon-reload
    systemctl try-restart "$service"
    echo "hardened_malloc is $1 for $service."
}

case ${1:-} in
    "") status ;;
    on | off) if (( $# != 2 )); then usage 1; fi; switch "$1" "$2" ;;
    update) update ;;
    newer) newer_version ;;            # used by the daily report
    install) prepare; build "$2" ;;    # used by the setup script
    -h | --help) usage 0 ;;
    *) usage 1 ;;
esac
SCRIPT

    write_file /usr/local/bin/server-check 0755 <<'SCRIPT'
#!/usr/bin/env bash
#
# Shows whether the settings of hardened_arch-server are really active.

set -uo pipefail
if (( EUID != 0 )); then exec sudo -- "$0" "$@"; fi

readonly CONF=/etc/server-hardening
failed=0

title() { printf '\n\033[1m%s\033[0m\n' "$1"; }
ok()    { printf '  \033[32mok\033[0m    %s\n' "$*"; }
fail()  { printf '  \033[31mFAIL\033[0m  %s\n' "$*"; failed=$(( failed + 1 )); }
check() { local text=$1; shift; if "$@" &>/dev/null; then ok "$text"; else fail "$text"; fi; }
contains() { [[ $1 == *"$2"* ]]; }

check_parameters() {
    local parameter missing="" cmdline
    cmdline=" $(cat /proc/cmdline) "
    for parameter in $(cat "$CONF/kernel-params"); do
        if [[ $cmdline != *" $parameter "* ]]; then missing+=" $parameter"; fi
    done
    if [[ -z $missing ]]; then ok "Kernel parameters"; else fail "Missing kernel parameters:$missing"; fi
}

# Compares every line of a sysctl file with the running kernel.
check_sysctl() {
    local key value optional path current count=0 wrong=0
    while IFS='=' read -r key value; do
        read -r key <<<"$key"
        read -r value <<<"$value"
        if [[ -z $key || $key == '#'* ]]; then continue; fi
        optional=0
        if [[ $key == -* ]]; then optional=1; key=${key#-}; fi
        for path in /proc/sys/${key//.//}; do
            if [[ ! -e $path ]]; then
                if (( ! optional )); then fail "$key does not exist in this kernel"; wrong=$(( wrong + 1 )); fi
                continue
            fi
            current=$(tr -s '[:space:]' ' ' <"$path")
            current=${current% }
            if [[ $current == disabled ]]; then current=0; fi    # binfmt_misc answers with a word
            count=$(( count + 1 ))
            if [[ $current != "$value" ]]; then
                fail "${path#/proc/sys/} is \"$current\" instead of \"$value\""
                wrong=$(( wrong + 1 ))
            fi
        done
    done < <(cat /etc/sysctl.d/90-hardening.conf /etc/sysctl.d/99-no-module-autoload.conf)
    if (( ! wrong )); then ok "$count kernel settings"; fi
}

check_swap() {
    local device devices
    devices=$(swapon --show=NAME --noheadings --raw)
    if [[ -z $devices ]]; then fail "There is no active swap"; return; fi
    for device in $devices; do
        if [[ $(lsblk -dno TYPE "$device" 2>/dev/null) == crypt ]]; then ok "Swap is encrypted"
        else fail "$device is not encrypted"; fi
    done
}

# Tries it for real: a user that is not on the list must not get out.
nobody_is_blocked() {
    ! timeout 5 setpriv --reuid=65534 --regid=65534 --clear-groups bash -c ': >/dev/tcp/1.1.1.1/443' 2>/dev/null
}

title "Kernel"
check "linux-hardened is running" contains "$(uname -r)" hardened
check_parameters
check_sysctl
check "Kernel memory is locked, even for root" contains "$(cat /sys/kernel/security/lockdown)" "[confidentiality]"
check "AppArmor is active" aa-enabled

title "Firewall"
rules=$(nft list table inet filter 2>/dev/null)
check "The firewall is active" contains "$rules" "chain new_connection"
check "Users that are not on the list cannot reach the internet" nobody_is_blocked
server-allow | sed 's/^/        /'

title "DNS and time"
if [[ -e /etc/unbound/unbound.conf ]] && systemctl is-enabled --quiet unbound.service; then
    check "Names are looked up by this server itself" grep -qE '^nameserver (::1|127\.0\.0\.1)$' /etc/resolv.conf
    check "DNSSEC signatures are checked" contains "$(drill -D archlinux.org 2>/dev/null | sed -n 's/^;; flags: \([^;]*\);.*/ \1 /p')" " ad "
else
    fail "unbound is off, the provider's DNS servers are in use"
fi
check "The clock follows authenticated time servers" contains "$(chronyc tracking 2>/dev/null)" ": Normal"

title "Memory"
check_swap
if pacman -Q hardened_malloc &>/dev/null; then
    check "hardened_malloc is in use" grep -q libhardened_malloc /proc/1/maps
fi

title "Services"
for unit in nftables unbound chronyd apparmor systemd-networkd systemd-oomd server-report.timer; do
    check "$unit starts at boot" systemctl is-enabled --quiet "$unit"
done
broken=$(systemctl list-units --failed --plain --no-legend | awk '{print $1}' | paste -sd ' ')
if [[ -z $broken ]]; then ok "No service has failed"; else fail "Failed services: $broken"; fi
if command -v podman >/dev/null; then
    check "Podman uses AppArmor" contains "$(podman info --format '{{.Host.Security.AppArmorEnabled}}' 2>/dev/null)" true
fi

if [[ -s /run/motd.d/90-server-report ]]; then echo; cat /run/motd.d/90-server-report; fi
echo
if (( failed )); then echo "Failed: $failed"; exit 1; fi
echo "Everything is active."
SCRIPT

    write_file /usr/local/bin/server-undo 0755 <<'SCRIPT'
#!/usr/bin/env bash
#
# Puts back every file and service that hardened_arch-server changed, as they were before it ran.
# Installed packages, the admin account and the passwords stay.

set -euo pipefail
if (( EUID != 0 )); then exec sudo -- "$0" "$@"; fi

readonly BACKUP=/var/lib/server-hardening/backup
if [[ ! -e $BACKUP/manifest ]]; then echo "There is nothing to undo."; exit 1; fi
read -r -p "Undo the hardening of this server? [y/N] " answer
if [[ $answer != [Yy]* ]]; then exit 1; fi

# Services that were off before are turned off while their files still exist.
while read -r unit state; do
    if [[ $state != enabled ]]; then systemctl --quiet disable "$unit" 2>/dev/null || true; fi
done <"$BACKUP/units"

while read -r kind path; do
    if [[ $kind == new ]]; then
        rm -f -- "$path"
    else
        cp -aT --remove-destination -- "$BACKUP/files$path" "$path"
    fi
done <"$BACKUP/manifest"
rm -rf -- /etc/server-hardening /var/cache/server-hardening

systemctl daemon-reload
while read -r unit state; do
    if [[ $state == enabled ]]; then systemctl --quiet enable "$unit" || true; fi
done <"$BACKUP/units"

if [[ -e $BACKUP/locked-users ]]; then
    while read -r user; do
        usermod --expiredate '' "$user" || true
        usermod --unlock "$user" 2>/dev/null || true
    done <"$BACKUP/locked-users"
fi
if [[ -e $BACKUP/files/boot/grub/grub.cfg ]]; then grub-mkconfig -o /boot/grub/grub.cfg; fi

mv -- "$BACKUP" "$BACKUP-undone-$(date +%Y%m%d-%H%M%S)"
echo "Done. Reboot to finish: systemctl reboot"
SCRIPT
    ok "server-check, server-allow, server-malloc, server-undo"
}

# --- 13. Daily report ----------------------------------------------------------------------------

configure_report() {
    step "Setting up the daily report"
    write_file /usr/local/lib/server-hardening/report 0755 <<'SCRIPT'
#!/usr/bin/env bash
#
# Looks for updates, known vulnerabilities and other things to do. It installs nothing.
# The result is shown at login and written to the system log.

set -uo pipefail
report=/run/motd.d/90-server-report
lines=()

# A separate copy of the package lists. Updating the real ones without installing the updates can
# break the next package installation.
lists=$(mktemp -d)
trap 'rm -rf -- "$lists"' EXIT
chmod 0755 "$lists"
ln -s /var/lib/pacman/local "$lists/local"
if pacman -Sy --dbpath "$lists" --logfile /dev/null &>/dev/null; then
    updates=$(pacman -Qu --dbpath "$lists" 2>/dev/null | grep -vc '\[ignored\]')
    if (( updates )); then lines+=("Updates waiting: $updates. Install them with: sudo pacman -Syu"); fi
else
    lines+=("The package servers could not be reached, so updates were not checked.")
fi

if vulnerable=$(arch-audit -qq 2>/dev/null) && fixed=$(arch-audit -uqq 2>/dev/null); then
    if [[ -n $fixed ]]; then lines+=("These updates fix known vulnerabilities: $(paste -sd ' ' <<<"$fixed")"); fi
    open=$(grep -vxF -- "${fixed:-/}" <<<"$vulnerable" | grep -c .)
    if (( open )); then lines+=("Packages with a known vulnerability but no fix yet: $open. Details: sudo arch-audit"); fi
else
    lines+=("The list of known vulnerabilities could not be downloaded.")
fi

if newer=$(server-malloc newer 2>/dev/null) && [[ -n $newer ]]; then
    lines+=("hardened_malloc $newer is available. Install it with: server-malloc update")
fi

if [[ ! -d /usr/lib/modules/$(uname -r) ]]; then lines+=("The kernel was updated. Reboot to use the new one."); fi
new_files=$(find /etc -name '*.pacnew' -printf '%p ' 2>/dev/null)
if [[ -n $new_files ]]; then lines+=("Updates brought new versions of files that were changed here: $new_files"); fi
if (( ! ${#lines[@]} )); then lines=("Nothing to do."); fi

{
    echo "Server report, $(date '+%F %H:%M'):"
    printf '  - %s\n' "${lines[@]}"
} | tee "$report"
SCRIPT
    write_file /etc/systemd/system/server-report.service <<'EOF'
[Unit]
Description=Report about updates and known vulnerabilities
Wants=network-online.target
After=network-online.target unbound.service

[Service]
Type=oneshot
ExecStart=/usr/local/lib/server-hardening/report
RuntimeDirectory=motd.d
RuntimeDirectoryPreserve=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
NoNewPrivileges=yes
EOF
    write_file /etc/systemd/system/server-report.timer <<'EOF'
[Unit]
Description=Daily report about updates and known vulnerabilities

[Timer]
OnBootSec=3min
OnUnitActiveSec=1d

[Install]
WantedBy=timers.target
EOF
    run systemctl daemon-reload
    enable_unit server-report.timer
    ok "Daily report, shown at login"
}

# --- 14. hardened_malloc -------------------------------------------------------------------------

configure_malloc() {
    if (( ! INSTALL_MALLOC )); then return 0; fi
    step "Building hardened_malloc"
    if [[ -e $CONF_DIR/malloc-commit ]]; then ok "Already installed"; return 0; fi
    backup /etc/ld.so.preload
    if ! run /usr/local/bin/server-malloc install "$MALLOC_COMMIT"; then
        warn "hardened_malloc could not be built. Try again later with: server-malloc install $MALLOC_COMMIT"
        return 0
    fi
    ok "hardened_malloc, used by every program that starts from now on"
}

# --- 15. Boot menu -------------------------------------------------------------------------------

configure_grub() {
    local config=/boot/grub/grub.cfg first
    write_file /etc/default/grub.d/99-hardening.cfg <<EOF
# linux-hardened starts by default. The other kernels stay in the menu.
GRUB_DEFAULT=0
GRUB_TIMEOUT=5
GRUB_TIMEOUT_STYLE=menu
GRUB_DISABLE_SUBMENU=y
GRUB_TOP_LEVEL=/boot/vmlinuz-linux-hardened
GRUB_CMDLINE_LINUX_DEFAULT="\$GRUB_CMDLINE_LINUX_DEFAULT ${KERNEL_PARAMS[*]}"
EOF
    if (( DRY_RUN )); then info "would run:   grub-mkconfig -o $config"; return 0; fi
    # The new menu replaces the old one only if its first entry is right.
    grub-mkconfig -o "$config.hardening"
    first=$(grep -m 2 -E '^[[:space:]]*(linux|initrd)[[:space:]]' "$config.hardening")
    if [[ $first != *vmlinuz-linux-hardened*"${KERNEL_PARAMS[*]}"*initramfs-linux-hardened.img* ]]; then
        die "The new boot menu does not start linux-hardened, so the old menu was kept:
        $first"
    fi
    backup "$config"
    mv -f -- "$config.hardening" "$config"
}

configure_systemd_boot() {
    local word name current=""
    # shellcheck disable=SC2013
    for word in $(cat /proc/cmdline); do
        if [[ $word == initrd=* || " ${KERNEL_PARAMS[*]} " == *" $word "* ]]; then continue; fi
        current+="$word "
    done
    for name in hardened lts; do
        if (( ! DRY_RUN )) && [[ ! -e /boot/vmlinuz-linux-$name ]]; then continue; fi
        write_file "/boot/loader/entries/arch-linux-$name.conf" <<EOF
title   Arch Linux (linux-$name)
linux   /vmlinuz-linux-$name
initrd  /initramfs-linux-$name.img
options $current${KERNEL_PARAMS[*]}
EOF
    done
    {
        grep -vE '^(default|timeout)[[:space:]]' /boot/loader/loader.conf 2>/dev/null || true
        printf 'default arch-linux-hardened.conf\ntimeout 5\n'
    } | write_file /boot/loader/loader.conf
    # A default that was chosen in the firmware would win over the file above.
    run bootctl set-default "" || true
}

configure_boot() {
    local file
    step "Setting up the boot menu and kernel parameters"
    for file in /boot/vmlinuz-linux-hardened /boot/initramfs-linux-hardened.img; do
        if (( ! DRY_RUN )) && [[ ! -s $file ]]; then
            die "$file is missing, so the boot menu was not changed. Try this first: mkinitcpio -P"
        fi
    done
    if (( $(free_mib /boot) == 0 )); then die "/boot is full, so the new boot files may be damaged."; fi
    printf '%s\n' "${KERNEL_PARAMS[*]}" | write_file "$CONF_DIR/kernel-params"
    if [[ $BOOTLOADER == grub ]]; then configure_grub; else configure_systemd_boot; fi
    ok "linux-hardened starts by default"
}

# --- 16. End -------------------------------------------------------------------------------------

finish() {
    step "Finished"
    if (( DRY_RUN )); then info "Dry run: nothing was changed."; return 0; fi
    if (( ${#WARNINGS[@]} )); then
        echo "    Please look at these points:"
        printf '      - %s\n' "${WARNINGS[@]}"
    fi
    cat <<EOF

    The new settings become active with a reboot. After it, run: server-check

      server-check     shows whether every setting is active
      server-allow     opens ports, lets users reach the internet, loads kernel modules
      server-malloc    turns hardened_malloc off for a service, or updates it
      server-undo      puts everything back as it was

    If the server cannot be reached after the reboot, log in as root in the provider's web console
    and run server-undo. The boot menu there also has the other kernel.

EOF
    if ask_yn "Reboot now?" y; then systemctl reboot; fi
}

main() {
    parse_arguments "$@"
    preflight
    ask_questions
    start_logging
    trap 'on_error "$LINENO" "$BASH_COMMAND"' ERR
    install_helpers    # first, so that server-undo is there if a later step fails
    block_unused_drivers
    install_packages
    setup_accounts
    configure_network
    configure_dns
    configure_time
    configure_firewall
    configure_kernel_settings
    configure_system
    configure_swap
    configure_podman
    configure_report
    configure_malloc
    configure_boot
    finish
}

main "$@"
