#!/bin/bash

set -e

# Wymagane uprawnienia administratora
if [ "$EUID" -ne 0 ]; then
    echo "Uruchom skrypt poleceniem: sudo ./cis_hardening.sh"
    exit 1
fi

BACKUP_DIR="/var/backups/cis-hardening-$(date +%Y%m%d-%H%M%S)"

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

# CIS 1.2.1.11
# Ensure repositories are set to HTTPS

#Przeszukanie plików .list oraz .sources
# i zamiana adresów HTTP na HTTPS.

shopt -s nullglob

for file in /etc/apt/sources.list.d/*.list \
            /etc/apt/sources.list.d/*.sources; do

    if [[ "$file" == *.list ]]; then

        # Pliki w starszym formacie .list
        pattern='^[[:space:]]*deb(-src)?[[:space:]].*http://'
        sed_rule='/^[[:space:]]*deb(-src)?[[:space:]]/ s#http://#https://#g'

    else

        # Pliki w formacie deb822 .sources
        pattern='^[[:space:]]*URIs:[[:space:]].*http://'
        sed_rule='/^[[:space:]]*URIs:[[:space:]]/I s#http://#https://#g'

    fi

    # Kopia zapasowa i zmiana tylko plików zawierających HTTP
    if grep -Eiq "$pattern" "$file"; then
        cp -a --parents "$file" "$BACKUP_DIR/"
        sed -i -E "$sed_rule" "$file"
    fi

done


# CIS 1.2.1.15
# Ensure Acquire::Check-Date is configured


# Utworzenie pliku konfiguracyjnego APT
# i jawne włączenie sprawdzania dat.

APT_CONFIG="/etc/apt/apt.conf.d/99-no-insecure-repositories"

mkdir -p /etc/apt/apt.conf.d

if [ -f "$APT_CONFIG" ]; then
    cp -a --parents "$APT_CONFIG" "$BACKUP_DIR/"
fi

touch "$APT_CONFIG"

# Dodanie ustawienia, jeżeli jeszcze go nie ma
if ! grep -Fq 'Acquire::Check-Date "true";' "$APT_CONFIG"; then
    printf '%s\n' 'Acquire::Check-Date "true";' >> "$APT_CONFIG"
fi

chmod 644 "$APT_CONFIG"


# CIS 1.3.1.1
# Ensure AppArmor packages are installed

# Aktualizacja list pakietów
apt-get update

# Instalacja AppArmor oraz narzędzi AppArmor Utilities
apt-get install -y apparmor apparmor-utils


# CIS 1.3.1.2
# Ensure AppArmor is enabled

# Usunięcie parametru apparmor=0 z konfiguracji GRUB

shopt -s nullglob

GRUB_FILES=(
    /etc/default/grub
    /etc/default/grub.d/*.cfg
)

for file in "${GRUB_FILES[@]}"; do

    [ -f "$file" ] || continue

    if grep -Eq '^[[:space:]]*GRUB_CMDLINE_LINUX(_DEFAULT)?=.*apparmor=0' "$file"; then

        cp -a --parents "$file" "$BACKUP_DIR/"

        sed -i -E \
            '/^[[:space:]]*GRUB_CMDLINE_LINUX(_DEFAULT)?=/ s/(^|[[:space:]"])apparmor=0([[:space:]"]|$)/\1\2/g' \
            "$file"

    fi

done

# Włączenie uruchamiania AppArmor podczas startu systemu
systemctl enable apparmor.service

# Aktualizacja konfiguracji GRUB
update-grub

# CIS 1.5.5
# Ensure kernel.dmesg_restrict is configured

SYSCTL_FILES=(
    /etc/sysctl.conf
    /etc/sysctl.d/*.conf
)

# Uwzględnienie pliku sysctl używanego przez UFW, jeżeli jest skonfigurowany
if [ -f /etc/default/ufw ]; then
    UFW_SYSCTL=$(sed -nE \
        's/^[[:space:]]*IPT_SYSCTL=[[:space:]]*"?([^"]+)"?.*/\1/p' \
        /etc/default/ufw | head -n 1)

    if [ -n "${UFW_SYSCTL:-}" ] && [ -f "$UFW_SYSCTL" ]; then
        SYSCTL_FILES+=("$UFW_SYSCTL")
    fi
fi

# Usunięcie wcześniejszych ustawień tego parametru,
# aby nie nadpisywały nowej konfiguracji.

declare -A PROCESSED_SYSCTL_FILES=()

for candidate in "${SYSCTL_FILES[@]}"; do

    [ -f "$candidate" ] || continue

    file=$(readlink -f "$candidate")

    [ -n "$file" ] && [ -f "$file" ] || continue

    if [[ -n "${PROCESSED_SYSCTL_FILES[$file]+x}" ]]; then
        continue
    fi

    PROCESSED_SYSCTL_FILES["$file"]=1

    if grep -Eq '^[[:space:]]*kernel\.dmesg_restrict[[:space:]]*=' "$file"; then

        cp -a --parents "$file" "$BACKUP_DIR/"

        sed -i -E \
            '/^[[:space:]]*kernel\.dmesg_restrict[[:space:]]*=/ s/^/# CIS hardening - poprzednie ustawienie: /' \
            "$file"

    fi

done

# Utworzenie pliku z ustawieniami CIS
SYSCTL_CONFIG="/etc/sysctl.d/zzzz-cis-hardening.conf"

if [ -f "$SYSCTL_CONFIG" ]; then
    cp -a --parents "$SYSCTL_CONFIG" "$BACKUP_DIR/"
fi

touch "$SYSCTL_CONFIG"

cat >> "$SYSCTL_CONFIG" <<'EOF'
kernel.dmesg_restrict = 1
EOF

# CIS 1.5.9
# Ensure kernel.randomize_va_space is configured

# Usunięcie wcześniejszych ustawień parametru,
# aby nie nadpisywały nowej konfiguracji.

for candidate in "${SYSCTL_FILES[@]}"; do

    [ -f "$candidate" ] || continue

    file=$(readlink -f "$candidate")

    [ -n "$file" ] && [ -f "$file" ] || continue

    if grep -Eq '^[[:space:]]*kernel\.randomize_va_space[[:space:]]*=' "$file"; then

        cp -a --parents "$file" "$BACKUP_DIR/"

        sed -i -E \
            '/^[[:space:]]*kernel\.randomize_va_space[[:space:]]*=/ s/^/# CIS hardening - poprzednie ustawienie: /' \
            "$file"

    fi

done

# Dodanie ustawienia ASLR do konfiguracji CIS

cat >> "$SYSCTL_CONFIG" <<'EOF'
kernel.randomize_va_space = 2
EOF

# Załadowanie ustawień jądra z plików konfiguracyjnych
sysctl --system


# CIS 2.1.3
# Ensure DHCP server services are not in use

# Zatrzymanie usług DHCP Kea

systemctl stop kea-dhcp-ddns-server.service 2>/dev/null || true
systemctl stop kea-dhcp4-server.service 2>/dev/null || true
systemctl stop kea-dhcp6-server.service 2>/dev/null || true

# Usunięcie pakietu Kea, jeżeli jest zainstalowany

if dpkg-query -s kea >/dev/null 2>&1; then
    apt-get remove -y kea
fi

# CIS 2.1.4
# Ensure DNS server services are not in use

# Zatrzymanie usługi DNS BIND9

systemctl stop named.service 2>/dev/null || true

# Usunięcie pakietu BIND9, jeżeli jest zainstalowany

if dpkg-query -s bind9 >/dev/null 2>&1; then
    apt-get purge -y bind9
fi


# CIS 2.1.5
# Ensure dnsmasq services are not in use

# Zatrzymanie usługi DNSMasq

systemctl stop dnsmasq.service 2>/dev/null || true

# Usunięcie pakietu DNSMasq, jeżeli jest zainstalowany

if dpkg-query -s dnsmasq >/dev/null 2>&1; then
    apt-get purge -y dnsmasq
fi


# CIS 2.1.6
# Ensure FTP server services are not in use

# Zatrzymanie usługi FTP

systemctl stop vsftpd.service 2>/dev/null || true

# Usunięcie pakietu vsftpd, jeżeli jest zainstalowany

if dpkg-query -s vsftpd >/dev/null 2>&1; then
    apt-get purge -y vsftpd
fi


# CIS 2.1.7
# Ensure LDAP server services are not in use

# Zatrzymanie usługi LDAP

systemctl stop slapd.service 2>/dev/null || true

# Usunięcie pakietu slapd, jeżeli jest zainstalowany

if dpkg-query -s slapd >/dev/null 2>&1; then
    apt-get purge -y slapd
fi


# CIS 2.1.14
# Ensure Samba file server services are not in use

# Zatrzymanie usługi Samba

systemctl stop smbd.service 2>/dev/null || true

# Usunięcie pakietu Samba, jeżeli jest zainstalowany

if dpkg-query -s samba >/dev/null 2>&1; then
    apt-get purge -y samba
fi


# CIS 2.1.16
# Ensure Telnet server services are not in use

# Zatrzymanie usługi inetutils-inetd,
# która może obsługiwać serwer Telnet

systemctl stop inetutils-inetd.service 2>/dev/null || true

# Usunięcie pakietów telnetd oraz telnetd-ssl,
# jeżeli są zainstalowane

TELNET_PACKAGES=()

if dpkg-query -s telnetd >/dev/null 2>&1; then
    TELNET_PACKAGES+=(telnetd)
fi

if dpkg-query -s telnetd-ssl >/dev/null 2>&1; then
    TELNET_PACKAGES+=(telnetd-ssl)
fi

if [ "${#TELNET_PACKAGES[@]}" -gt 0 ]; then
    apt-get purge -y "${TELNET_PACKAGES[@]}"
fi


# Przygotowanie pliku z ustawieniami CIS
SYSCTL_CONFIG="/etc/sysctl.d/zzzz-cis-hardening.conf"

mkdir -p /etc/sysctl.d

# Lista plików z wcześniejszymi ustawieniami
shopt -s nullglob

SYSCTL_FILES=(
    /etc/sysctl.conf
    /etc/sysctl.d/*.conf
)

# Uwzględnienie pliku sysctl wykorzystywanego przez UFW
if [ -f /etc/default/ufw ]; then

    UFW_SYSCTL=$(awk -F= \
        '/^[[:space:]]*IPT_SYSCTL=/ {
            gsub(/[[:space:]"]/, "", $2)
            print $2
            exit
        }' /etc/default/ufw)

    if [ -n "${UFW_SYSCTL:-}" ] && [ -f "$UFW_SYSCTL" ]; then
        SYSCTL_FILES+=("$UFW_SYSCTL")
    fi

fi

# Kopia zapasowa pliku CIS, jeżeli już istnieje
if [ -f "$SYSCTL_CONFIG" ]; then
    cp -an --parents "$SYSCTL_CONFIG" "$BACKUP_DIR/"
fi

touch "$SYSCTL_CONFIG"

# CIS 3.3.1.6
# Ensure net.ipv4.icmp_ignore_bogus_error_responses
# is configured

# Usunięcie wcześniejszych ustawień z innych plików

for file in "${SYSCTL_FILES[@]}"; do

    [ -f "$file" ] || continue
    [ "$file" = "$SYSCTL_CONFIG" ] && continue

    if grep -Eq '^[[:space:]]*net\.ipv4\.icmp_ignore_bogus_error_responses[[:space:]]*=' "$file"; then

        cp -an --parents "$file" "$BACKUP_DIR/"

        sed -i -E \
            '/^[[:space:]]*net\.ipv4\.icmp_ignore_bogus_error_responses[[:space:]]*=/ s/^/# CIS hardening - poprzednie ustawienie: /' \
            "$file"

    fi

done

# Zapisanie wymaganej wartości

sed -i -E \
    '/^[[:space:]]*net\.ipv4\.icmp_ignore_bogus_error_responses[[:space:]]*=/d' \
    "$SYSCTL_CONFIG"

printf '%s\n' \
    'net.ipv4.icmp_ignore_bogus_error_responses = 1' >> "$SYSCTL_CONFIG"

# CIS 3.3.1.7
# Ensure net.ipv4.icmp_echo_ignore_broadcasts
# is configured

# Usunięcie wcześniejszych ustawień z innych plików

for file in "${SYSCTL_FILES[@]}"; do

    [ -f "$file" ] || continue
    [ "$file" = "$SYSCTL_CONFIG" ] && continue

    if grep -Eq '^[[:space:]]*net\.ipv4\.icmp_echo_ignore_broadcasts[[:space:]]*=' "$file"; then

        cp -an --parents "$file" "$BACKUP_DIR/"

        sed -i -E \
            '/^[[:space:]]*net\.ipv4\.icmp_echo_ignore_broadcasts[[:space:]]*=/ s/^/# CIS hardening - poprzednie ustawienie: /' \
            "$file"

    fi

done

# Zapisanie wymaganej wartości

sed -i -E \
    '/^[[:space:]]*net\.ipv4\.icmp_echo_ignore_broadcasts[[:space:]]*=/d' \
    "$SYSCTL_CONFIG"

printf '%s\n' \
    'net.ipv4.icmp_echo_ignore_broadcasts = 1' >> "$SYSCTL_CONFIG"

# CIS 3.3.1.8
# Ensure net.ipv4.conf.all.accept_redirects
# is configured

# Usunięcie wcześniejszych ustawień z innych plików

for file in "${SYSCTL_FILES[@]}"; do

    [ -f "$file" ] || continue
    [ "$file" = "$SYSCTL_CONFIG" ] && continue

    if grep -Eq '^[[:space:]]*net\.ipv4\.conf\.all\.accept_redirects[[:space:]]*=' "$file"; then

        cp -an --parents "$file" "$BACKUP_DIR/"

        sed -i -E \
            '/^[[:space:]]*net\.ipv4\.conf\.all\.accept_redirects[[:space:]]*=/ s/^/# CIS hardening - poprzednie ustawienie: /' \
            "$file"

    fi

done

# Zapisanie wymaganej wartości

sed -i -E \
    '/^[[:space:]]*net\.ipv4\.conf\.all\.accept_redirects[[:space:]]*=/d' \
    "$SYSCTL_CONFIG"

printf '%s\n' \
    'net.ipv4.conf.all.accept_redirects = 0' >> "$SYSCTL_CONFIG"


# CIS 3.3.1.14
# Ensure net.ipv4.conf.all.accept_source_route
# is configured

# Usunięcie wcześniejszych ustawień z pozostałych plików

for file in "${SYSCTL_FILES[@]}"; do

    [ -f "$file" ] || continue
    [ "$file" = "$SYSCTL_CONFIG" ] && continue

    if grep -Eq '^[[:space:]]*net\.ipv4\.conf\.all\.accept_source_route[[:space:]]*=' "$file"; then

        cp -an --parents "$file" "$BACKUP_DIR/"

        sed -i -E \
            '/^[[:space:]]*net\.ipv4\.conf\.all\.accept_source_route[[:space:]]*=/ s/^/# CIS hardening - poprzednie ustawienie: /' \
            "$file"

    fi

done

# Zapisanie wymaganej wartości

sed -i -E \
    '/^[[:space:]]*net\.ipv4\.conf\.all\.accept_source_route[[:space:]]*=/d' \
    "$SYSCTL_CONFIG"

printf '%s\n' \
    'net.ipv4.conf.all.accept_source_route = 0' >> "$SYSCTL_CONFIG"

# CIS 3.3.1.18
# Ensure net.ipv4.tcp_syncookies is configured

# Usunięcie wcześniejszych ustawień z pozostałych plików

for file in "${SYSCTL_FILES[@]}"; do

    [ -f "$file" ] || continue
    [ "$file" = "$SYSCTL_CONFIG" ] && continue

    if grep -Eq '^[[:space:]]*net\.ipv4\.tcp_syncookies[[:space:]]*=' "$file"; then

        cp -an --parents "$file" "$BACKUP_DIR/"

        sed -i -E \
            '/^[[:space:]]*net\.ipv4\.tcp_syncookies[[:space:]]*=/ s/^/# CIS hardening - poprzednie ustawienie: /' \
            "$file"

    fi

done

# Zapisanie wymaganej wartości

sed -i -E \
    '/^[[:space:]]*net\.ipv4\.tcp_syncookies[[:space:]]*=/d' \
    "$SYSCTL_CONFIG"

printf '%s\n' \
    'net.ipv4.tcp_syncookies = 1' >> "$SYSCTL_CONFIG"

# CIS 4.1.1
# Ensure ufw is installed

# Instalacja zapory sieciowej UFW

apt-get install -y ufw

# CIS 4.1.2
# Ensure ufw service is configured

# Usunięcie maskowania usługi UFW

systemctl unmask ufw.service

# Włączenie usługi i uruchomienie jej

systemctl --now enable ufw.service

# Włączenie zapory sieciowej UFW

ufw --force enable

# CIS 4.1.3
# Ensure ufw incoming default is configured

# Domyślne blokowanie ruchu przychodzącego

ufw default deny incoming

# CIS 5.2.2
# Ensure sudo commands use pty

# Usunięcie ustawień wyłączających use_pty

for file in /etc/sudoers /etc/sudoers.d/*; do

    [ -f "$file" ] || continue

    if grep -Pq '^[[:space:]]*Defaults[[:space:]].*!use_pty\b' "$file"; then

        cp -an --parents "$file" "$BACKUP_DIR/"

        sed -i -E \
            -e 's/([[:space:],])!use_pty([[:space:],]|$)/\1\2/g' \
            -e 's/,[[:space:]]*,/,/g' \
            -e 's/^[[:space:]]*Defaults[[:space:]]*,/Defaults /' \
            -e 's/,[[:space:]]*$//' \
            -e '/^[[:space:]]*Defaults[[:space:]]*$/s/^/# CIS hardening - usunięto !use_pty: /' \
            "$file"

    fi

done

# Utworzenie pliku konfiguracyjnego sudo

SUDOERS_CONFIG="/etc/sudoers.d/99-cis-use-pty"

if [ -f "$SUDOERS_CONFIG" ]; then
    cp -an --parents "$SUDOERS_CONFIG" "$BACKUP_DIR/"
fi

# Włączenie use_pty

printf '%s\n' 'Defaults use_pty' > "$SUDOERS_CONFIG"

# Ustawienie odpowiednich uprawnień

chmod 0440 "$SUDOERS_CONFIG"

# Sprawdzenie składni konfiguracji, jeśli dostępne jest visudo

if command -v visudo >/dev/null 2>&1; then
    visudo -cf /etc/sudoers
fi

# CIS 5.2.3
# Ensure sudo log file exists

# Instalacja rsyslog

apt-get install -y rsyslog

# Utworzenie katalogu konfiguracji rsyslog

mkdir -p /etc/rsyslog.d

# Plik konfiguracji rejestrowania zdarzeń sudo

RSYSLOG_CONFIG="/etc/rsyslog.d/30-sudo.conf"

# Kopia zapasowa istniejącej konfiguracji

if [ -f "$RSYSLOG_CONFIG" ]; then
    cp -an --parents "$RSYSLOG_CONFIG" "$BACKUP_DIR/"
fi

# Konfiguracja zapisywania zdarzeń authpriv do pliku sudo.log

cat > "$RSYSLOG_CONFIG" <<'EOF'
# CIS 5.2.3 - durable sudo event capture
authpriv.*    /var/log/sudo.log
EOF

# Utworzenie pliku dziennika

touch /var/log/sudo.log

# Ustawienie właściciela, grupy i uprawnień

chown root:adm /var/log/sudo.log
chmod 0640 /var/log/sudo.log

# Włączenie i uruchomienie rsyslog

systemctl --now enable rsyslog.service

# Ponowne uruchomienie rsyslog z nową konfiguracją

systemctl restart rsyslog.service

# CIS 5.3.3.1.1
# Ensure password failed attempts lockout is configured

# Plik konfiguracji faillock
FAILLOCK_CONFIG="/etc/security/faillock.conf"

# Kopia zapasowa istniejącej konfiguracji
if [ -f "$FAILLOCK_CONFIG" ]; then
    cp -an --parents "$FAILLOCK_CONFIG" "$BACKUP_DIR/"
fi

# Usunięcie wcześniejszych aktywnych ustawień deny
sed -i -E \
    '/^[[:space:]]*deny[[:space:]]*=/d' \
    "$FAILLOCK_CONFIG"

# Ustawienie blokady po 5 nieudanych próbach
printf '%s\n' 'deny = 5' >> "$FAILLOCK_CONFIG"

# Usunięcie argumentów deny z konfiguracji PAM,
# zgodnie z zaleceniem CIS

for file in /usr/share/pam-configs/*; do

    [ -f "$file" ] || continue

    if grep -Eq 'pam_faillock\.so.*[[:space:]]deny=' "$file"; then

        cp -an --parents "$file" "$BACKUP_DIR/"

        sed -i -E \
            '/pam_faillock\.so/ s/[[:space:]]+deny=[^[:space:]]+//g' \
            "$file"

    fi

done

# CIS 6.1.1.1.1
# Ensure journald service is active

# Usunięcie ewentualnego maskowania usługi
systemctl unmask systemd-journald.service

# Włączenie i uruchomienie usługi
systemctl --now enable systemd-journald.service || \
    systemctl start systemd-journald.service


# CIS 6.1.1.1.6
# Ensure journald Storage is configured

# Katalog konfiguracji journald
JOURNALD_DIR="/etc/systemd/journald.conf.d"

# Plik konfiguracji CIS
JOURNALD_CONFIG="$JOURNALD_DIR/99-cis-storage.conf"

# Utworzenie katalogu
mkdir -p "$JOURNALD_DIR"

# Kopia zapasowa istniejącego pliku
if [ -f "$JOURNALD_CONFIG" ]; then
    cp -an --parents "$JOURNALD_CONFIG" "$BACKUP_DIR/"
fi

# Konfiguracja trwałego przechowywania logów
cat > "$JOURNALD_CONFIG" <<'EOF'
[Journal]
Storage=persistent
EOF

# Zastosowanie konfiguracji journald
systemctl reload-or-restart systemd-journald.service

# --------------------------------------------------
# CIS 6.1.2.1
# Ensure rsyslog is installed
# --------------------------------------------------

# Instalacja rsyslog
apt-get install -y rsyslog

# CIS 6.1.2.3
# Ensure rsyslog log file creation mode is configured

# Pliki konfiguracji rsyslog
RSYSLOG_FILES=(
    /etc/rsyslog.conf
    /etc/rsyslog.d/*.conf
)

FILECREATE_MODE_FOUND=false

# Aktualizacja istniejących ustawień FileCreateMode

for file in "${RSYSLOG_FILES[@]}"; do

    [ -f "$file" ] || continue

    if grep -Eq '^[[:space:]]*\$FileCreateMode([[:space:]]|$)' "$file"; then

        cp -an --parents "$file" "$BACKUP_DIR/"

        sed -i -E \
            '/^[[:space:]]*\$FileCreateMode([[:space:]]|$)/ s/^[[:space:]]*\$FileCreateMode.*/$FileCreateMode 0640/' \
            "$file"

        FILECREATE_MODE_FOUND=true

    fi

done

# Jeżeli wcześniej nie było ustawienia,
# utworzenie osobnego pliku konfiguracyjnego

if [ "$FILECREATE_MODE_FOUND" = false ]; then

    RSYSLOG_CONFIG="/etc/rsyslog.d/00-cis-filecreatemode.conf"

    if [ -f "$RSYSLOG_CONFIG" ]; then
        cp -an --parents "$RSYSLOG_CONFIG" "$BACKUP_DIR/"
    fi

    cat > "$RSYSLOG_CONFIG" <<'EOF'
$FileCreateMode 0640
EOF

fi

# Ponowne uruchomienie rsyslog
systemctl restart rsyslog.service

# --------------------------------------------------
# CIS 6.3.1
# Ensure AIDE is installed
# --------------------------------------------------

# Instalacja AIDE i AIDE Common

apt-get install -y aide aide-common

# Inicjalizacja bazy danych AIDE

aideinit

# Przeniesienie nowo utworzonej bazy do aktywnej lokalizacji

mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db

# CIS 6.3.2
# Ensure filesystem integrity is regularly checked

# Usunięcie ewentualnego maskowania usługi i timera AIDE

systemctl unmask dailyaidecheck.timer
systemctl unmask dailyaidecheck.service

# Włączenie i uruchomienie timera AIDE

systemctl --now enable dailyaidecheck.timer

# CIS 7.1.1
# Ensure access to /etc/passwd is configured

# Ustawienie odpowiednich uprawnień

chmod u-x,go-wx /etc/passwd

# Ustawienie właściciela i grupy root

chown root:root /etc/passwd

# CIS 7.1.5
# Ensure access to /etc/shadow is configured

# Ustawienie właściciela root i grupy shadow

chown root:shadow /etc/shadow

# Ograniczenie uprawnień dostępu do pliku

chmod u-x,g-wx,o-rwx /etc/shadow

# CIS 7.2.1
# Ensure accounts in /etc/passwd use shadowed passwords

# Konwersja kont na mechanizm shadow passwords

pwconv

# CIS 7.2.2
# Ensure /etc/shadow password fields are not empty

# Pobranie nazw kont posiadających puste pole hasła

mapfile -t EMPTY_PASSWORD_USERS < <(
    awk -F: '$2 == "" {print $1}' /etc/shadow
)

# Zablokowanie kont bez hasła

for username in "${EMPTY_PASSWORD_USERS[@]}"; do

    passwd -l "$username"

done
