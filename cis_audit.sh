#!/bin/bash

REPORT="cis_audit_report.txt"

echo "=== CIS Compliance Audit ===" > "$REPORT"
echo "Data: $(date)" >> "$REPORT"
echo "" >> "$REPORT"

pass=0
fail=0

check_result() {
    if [ "$1" = "PASS" ]; then
        pass=$((pass+1))
    else
        fail=$((fail+1))
    fi

    echo "$2 : $1" | tee -a "$REPORT"
}

# CIS 1.2.1.11 - APT repositories must use HTTPS

http_list=$(grep -Pri -- '^\s*deb\s+http://' /etc/apt/sources.list.d/*.list 2>/dev/null || true)

http_sources=$(grep -Pri -- '^\s*URIs:\s+http://' /etc/apt/sources.list.d/*.sources 2>/dev/null || true)

if [ -z "$http_list" ] && [ -z "$http_sources" ]; then
    check_result PASS "CIS 1.2.1.11 APT repositories HTTPS"
else
    check_result FAIL "CIS 1.2.1.11 APT repositories HTTPS"

    if [ -n "$http_list" ]; then
        echo "Znalezione wpisy HTTP w plikach .list:" | tee -a "$REPORT"
        printf '%s\n' "$http_list" | tee -a "$REPORT"
    fi

    if [ -n "$http_sources" ]; then
        echo "Znalezione wpisy HTTP w plikach .sources:" | tee -a "$REPORT"
        printf '%s\n' "$http_sources" | tee -a "$REPORT"
    fi
fi

# CIS 1.2.1.15 - APT Check-Date
if apt-config dump | grep -Fq 'Acquire::Check-Date "true";'; then
    check_result PASS "CIS 1.2.1.15 Acquire::Check-Date"
else
    check_result FAIL "CIS 1.2.1.15 Acquire::Check-Date"
fi

# CIS 1.3.1.1 - AppArmor packages
if dpkg -s apparmor >/dev/null 2>&1 &&
   dpkg -s apparmor-utils >/dev/null 2>&1; then
    check_result PASS "CIS 1.3.1.1 AppArmor packages"
else
    check_result FAIL "CIS 1.3.1.1 AppArmor packages"
fi

# CIS 1.3.1.2 - Ensure AppArmor is enabled

grub_readable=$(sudo test -r /boot/grub/grub.cfg && echo yes || echo no)

grub_disabled=$(sudo grep -E '^[[:space:]]*linux' /boot/grub/grub.cfg 2>/dev/null | grep -F 'apparmor=0' || true)

grub_dropin_disabled=$(sudo grep -F 'apparmor=0' /etc/default/grub.d/apparmor.cfg 2>/dev/null || true)

apparmor_enabled=$(systemctl is-enabled apparmor.service 2>/dev/null || true)

apparmor_active=$(systemctl is-active apparmor.service 2>/dev/null || true)

loaded_profiles=$(sudo /usr/sbin/apparmor_status 2>/dev/null | awk '/profiles are loaded/ {print $1; exit}')

if [ "$grub_readable" = "yes" ] &&
   [ -z "$grub_disabled" ] &&
   [ -z "$grub_dropin_disabled" ] &&
   [ "$apparmor_enabled" = "enabled" ] &&
   [ "$apparmor_active" = "active" ] &&
   [[ "$loaded_profiles" =~ ^[0-9]+$ ]] &&
   [ "$loaded_profiles" -gt 0 ]; then

    check_result PASS "CIS 1.3.1.2 AppArmor enabled"

else

    check_result FAIL "CIS 1.3.1.2 AppArmor enabled"

    echo "Szczegoly kontroli AppArmor:" | tee -a "$REPORT"
    echo "GRUB readable: $grub_readable" | tee -a "$REPORT"
    echo "GRUB apparmor=0: ${grub_disabled:-brak wpisu}" | tee -a "$REPORT"
    echo "GRUB drop-in apparmor=0: ${grub_dropin_disabled:-brak wpisu}" | tee -a "$REPORT"
    echo "AppArmor enabled: ${apparmor_enabled:-brak wyniku}" | tee -a "$REPORT"
    echo "AppArmor active: ${apparmor_active:-brak wyniku}" | tee -a "$REPORT"
    echo "Liczba zaladowanych profili: ${loaded_profiles:-brak wyniku}" | tee -a "$REPORT"

fi

# CIS 1.5.5 - kernel.dmesg_restrict

runtime_value=$(sysctl -n kernel.dmesg_restrict 2>/dev/null || true)

persistent_value=""
persistent_file=""

systemdsysctl=$(readlink -e /lib/systemd/systemd-sysctl 2>/dev/null ||
                readlink -e /usr/lib/systemd/systemd-sysctl 2>/dev/null || true)

if [ -n "$systemdsysctl" ]; then

    sysctl_files=()

    # UFW configuration
    if [ -f /etc/default/ufw ]; then
        ufw_file=$(awk -F= '/^[[:space:]]*IPT_SYSCTL=/ {print $2; exit}' /etc/default/ufw | xargs)

        if [ -n "$ufw_file" ]; then
            ufw_file=$(readlink -e "$ufw_file" 2>/dev/null || true)
            [ -n "$ufw_file" ] && sysctl_files+=("$ufw_file")
        fi
    fi

    sysctl_files+=(/etc/sysctl.conf)

    # Files read by systemd-sysctl, in benchmark audit order
    while IFS= read -r config_header; do
        config_file="${config_header#\# }"
        config_file=$(readlink -e "$config_file" 2>/dev/null || true)

        [ -n "$config_file" ] || continue

        already_added=0

        for existing_file in "${sysctl_files[@]}"; do
            if [ "$existing_file" = "$config_file" ]; then
                already_added=1
                break
            fi
        done

        if [ "$already_added" -eq 0 ]; then
            sysctl_files+=("$config_file")
        fi

    done < <("$systemdsysctl" --cat-config 2>/dev/null | tac | grep -Pio '^\h*#\h*/[^#\n\r\h]+\.conf\b')

    # Find the effective persistent setting
    for config_file in "${sysctl_files[@]}"; do
        [ -r "$config_file" ] || continue

        setting=$(grep -Pio '^\h*kernel\.dmesg_restrict\h*=\h*\H+\b' "$config_file" 2>/dev/null | tail -n 1)

        if [ -n "$setting" ]; then
            persistent_value=$(printf '%s\n' "$setting" | cut -d= -f2 | xargs)
            persistent_file="$config_file"
            break
        fi
    done
fi

if [ "$runtime_value" = "1" ] && [ "$persistent_value" = "1" ]; then
    check_result PASS "CIS 1.5.5 kernel.dmesg_restrict"
else
    check_result FAIL "CIS 1.5.5 kernel.dmesg_restrict"

    echo "Szczegoly kontroli:" | tee -a "$REPORT"
    echo "Wartosc runtime: ${runtime_value:-brak}" | tee -a "$REPORT"
    echo "Wartosc trwala: ${persistent_value:-brak}" | tee -a "$REPORT"
    echo "Plik konfiguracyjny: ${persistent_file:-nie znaleziono}" | tee -a "$REPORT"
fi

# CIS 1.5.9 - kernel.randomize_va_space

runtime_value=$(sysctl -n kernel.randomize_va_space 2>/dev/null || true)

persistent_value=""
persistent_file=""

systemdsysctl=$(readlink -e /lib/systemd/systemd-sysctl 2>/dev/null ||
                readlink -e /usr/lib/systemd/systemd-sysctl 2>/dev/null || true)

if [ -n "$systemdsysctl" ]; then

    sysctl_files=()

    # UFW configuration
    if [ -f /etc/default/ufw ]; then
        ufw_file=$(awk -F= '/^[[:space:]]*IPT_SYSCTL=/ {print $2; exit}' /etc/default/ufw | xargs)

        if [ -n "$ufw_file" ]; then
            ufw_file=$(readlink -e "$ufw_file" 2>/dev/null || true)
            [ -n "$ufw_file" ] && sysctl_files+=("$ufw_file")
        fi
    fi

    sysctl_files+=(/etc/sysctl.conf)

    # Files read by systemd-sysctl
    while IFS= read -r config_header; do
        config_file="${config_header#\# }"
        config_file=$(readlink -e "$config_file" 2>/dev/null || true)

        [ -n "$config_file" ] || continue

        already_added=0

        for existing_file in "${sysctl_files[@]}"; do
            if [ "$existing_file" = "$config_file" ]; then
                already_added=1
                break
            fi
        done

        if [ "$already_added" -eq 0 ]; then
            sysctl_files+=("$config_file")
        fi

    done < <("$systemdsysctl" --cat-config 2>/dev/null | tac | grep -Pio '^\h*#\h*/[^#\n\r\h]+\.conf\b')

    # Find the effective persistent setting
    for config_file in "${sysctl_files[@]}"; do
        [ -r "$config_file" ] || continue

        setting=$(grep -Pio '^\h*kernel\.randomize_va_space\h*=\h*\H+\b' "$config_file" 2>/dev/null | tail -n 1)

        if [ -n "$setting" ]; then
            persistent_value=$(printf '%s\n' "$setting" | cut -d= -f2 | xargs)
            persistent_file="$config_file"
            break
        fi
    done
fi

if [ "$runtime_value" = "2" ] && [ "$persistent_value" = "2" ]; then
    check_result PASS "CIS 1.5.9 kernel.randomize_va_space"
else
    check_result FAIL "CIS 1.5.9 kernel.randomize_va_space"

    echo "Szczegoly kontroli:" | tee -a "$REPORT"
    echo "Wartosc runtime: ${runtime_value:-brak}" | tee -a "$REPORT"
    echo "Wartosc trwala: ${persistent_value:-brak}" | tee -a "$REPORT"
    echo "Plik konfiguracyjny: ${persistent_file:-nie znaleziono}" | tee -a "$REPORT"
fi

# CIS 2.1.3 - DHCP server services not in use

kea_packages=$(dpkg-query -W -f='${binary:Package} ${db:Status-Status}\n' 2>/dev/null |
    awk '$2 == "installed" && $1 ~ /^kea($|-)/ {print $1}')

if [ -z "$kea_packages" ]; then

    check_result PASS "CIS 2.1.3 DHCP server not installed"

else

    kea_services="kea-dhcp-ddns-server.service kea-dhcp4-server.service kea-dhcp6-server.service"

    service_states=$(systemctl show $kea_services -p UnitFileState -p ActiveState 2>/dev/null || true)

    if [ -z "$service_states" ]; then

        check_result FAIL "CIS 2.1.3 DHCP server services"
        echo "Nie udalo sie odczytac stanu uslug Kea." | tee -a "$REPORT"

    elif printf '%s\n' "$service_states" | grep -Pqi '=(enabled|active)'; then

        check_result FAIL "CIS 2.1.3 DHCP server services"
        echo "Pakiety Kea:" | tee -a "$REPORT"
        echo "$kea_packages" | tee -a "$REPORT"
        echo "Stany uslug:" | tee -a "$REPORT"
        printf '%s\n' "$service_states" | tee -a "$REPORT"

    else

        check_result PASS "CIS 2.1.3 DHCP server services"

        echo "Pakiety Kea pozostaja zainstalowane:" | tee -a "$REPORT"
        echo "$kea_packages" | tee -a "$REPORT"
        echo "Nie wykryto uslug enabled ani active." | tee -a "$REPORT"
        echo "Wymagane reczne potwierdzenie, ze pakiety sa potrzebne jako zaleznosc." | tee -a "$REPORT"

    fi
fi

# CIS 2.1.4 - DNS server services not in use

bind9_status=$(dpkg-query -W -f='${db:Status-Status}' bind9 2>/dev/null || true)

if [ "$bind9_status" != "installed" ]; then

    check_result PASS "CIS 2.1.4 DNS server not installed"

else

    named_enabled=$(systemctl is-enabled named.service 2>/dev/null || true)
    named_active=$(systemctl is-active named.service 2>/dev/null || true)

    if [ -n "$named_enabled" ] &&
       [ -n "$named_active" ] &&
       [[ "$named_enabled" != *enabled* ]] &&
       [ "$named_active" != "active" ]; then

        check_result PASS "CIS 2.1.4 DNS server services"

    else

        check_result FAIL "CIS 2.1.4 DNS server services"

        echo "Szczegoly kontroli DNS:" | tee -a "$REPORT"
        echo "Status pakietu bind9: $bind9_status" | tee -a "$REPORT"
        echo "named.service enabled: ${named_enabled:-brak wyniku}" | tee -a "$REPORT"
        echo "named.service active: ${named_active:-brak wyniku}" | tee -a "$REPORT"

    fi
fi

# CIS 2.1.5 - DNSMasq services not in use

dnsmasq_status=$(dpkg-query -W -f='${db:Status-Status}' dnsmasq 2>/dev/null || true)

if [ "$dnsmasq_status" != "installed" ]; then

    check_result PASS "CIS 2.1.5 DNSMasq not installed"

else

    dnsmasq_enabled=$(systemctl is-enabled dnsmasq.service 2>/dev/null || true)
    dnsmasq_active=$(systemctl is-active dnsmasq.service 2>/dev/null || true)

    if [ -n "$dnsmasq_enabled" ] &&
       [ -n "$dnsmasq_active" ] &&
       [[ "$dnsmasq_enabled" != *enabled* ]] &&
       [ "$dnsmasq_active" != "active" ]; then

        check_result PASS "CIS 2.1.5 DNSMasq services"

    else

        check_result FAIL "CIS 2.1.5 DNSMasq services"

        echo "Szczegoly kontroli DNSMasq:" | tee -a "$REPORT"
        echo "Status pakietu: $dnsmasq_status" | tee -a "$REPORT"
        echo "Usluga enabled: ${dnsmasq_enabled:-brak wyniku}" | tee -a "$REPORT"
        echo "Usluga active: ${dnsmasq_active:-brak wyniku}" | tee -a "$REPORT"

    fi
fi

# CIS 2.1.6 - FTP server services not in use

vsftpd_status=$(dpkg-query -W -f='${db:Status-Status}' vsftpd 2>/dev/null || true)

if [ "$vsftpd_status" != "installed" ]; then

    check_result PASS "CIS 2.1.6 FTP server not installed"

else

    vsftpd_enabled=$(systemctl is-enabled vsftpd.service 2>/dev/null || true)
    vsftpd_active=$(systemctl is-active vsftpd.service 2>/dev/null || true)

    if [ -n "$vsftpd_enabled" ] &&
       [ -n "$vsftpd_active" ] &&
       [[ "$vsftpd_enabled" != *enabled* ]] &&
       [ "$vsftpd_active" != "active" ]; then

        check_result PASS "CIS 2.1.6 FTP server services"

    else

        check_result FAIL "CIS 2.1.6 FTP server services"

        echo "Szczegoly kontroli FTP:" | tee -a "$REPORT"
        echo "Status pakietu vsftpd: $vsftpd_status" | tee -a "$REPORT"
        echo "Usluga enabled: ${vsftpd_enabled:-brak wyniku}" | tee -a "$REPORT"
        echo "Usluga active: ${vsftpd_active:-brak wyniku}" | tee -a "$REPORT"

    fi
fi

# CIS 2.1.7 - LDAP server services not in use

slapd_status=$(dpkg-query -W -f='${db:Status-Status}' slapd 2>/dev/null || true)

if [ "$slapd_status" != "installed" ]; then

    check_result PASS "CIS 2.1.7 LDAP server not installed"

else

    slapd_enabled=$(systemctl is-enabled slapd.service 2>/dev/null || true)
    slapd_active=$(systemctl is-active slapd.service 2>/dev/null || true)

    if [ -n "$slapd_enabled" ] &&
       [ -n "$slapd_active" ] &&
       [[ "$slapd_enabled" != *enabled* ]] &&
       [ "$slapd_active" != "active" ]; then

        check_result PASS "CIS 2.1.7 LDAP server services"

    else

        check_result FAIL "CIS 2.1.7 LDAP server services"

        echo "Szczegoly kontroli LDAP:" | tee -a "$REPORT"
        echo "Status pakietu slapd: ${slapd_status:-brak}" | tee -a "$REPORT"
        echo "Usluga enabled: ${slapd_enabled:-brak wyniku}" | tee -a "$REPORT"
        echo "Usluga active: ${slapd_active:-brak wyniku}" | tee -a "$REPORT"

    fi
fi

# CIS 2.1.14 - Samba file server services not in use

samba_status=$(dpkg-query -W -f='${db:Status-Status}' samba 2>/dev/null || true)

if [ "$samba_status" != "installed" ]; then

    check_result PASS "CIS 2.1.14 Samba server not installed"

else

    smbd_enabled=$(systemctl is-enabled smbd.service 2>/dev/null || true)
    smbd_active=$(systemctl is-active smbd.service 2>/dev/null || true)

    if [ -n "$smbd_enabled" ] &&
       [ -n "$smbd_active" ] &&
       [[ "$smbd_enabled" != *enabled* ]] &&
       [ "$smbd_active" != "active" ]; then

        check_result PASS "CIS 2.1.14 Samba server services"

    else

        check_result FAIL "CIS 2.1.14 Samba server services"

        echo "Szczegoly kontroli Samba:" | tee -a "$REPORT"
        echo "Status pakietu samba: ${samba_status:-brak}" | tee -a "$REPORT"
        echo "Usluga smbd enabled: ${smbd_enabled:-brak wyniku}" | tee -a "$REPORT"
        echo "Usluga smbd active: ${smbd_active:-brak wyniku}" | tee -a "$REPORT"

    fi
fi

# CIS 2.1.16 - Telnet server services not in use

telnet_packages=$(dpkg-query -W -f='${binary:Package} ${db:Status-Status}\n' telnetd telnetd-ssl 2>/dev/null |
    awk '$2 == "installed" {print $1}' || true)

if [ -z "$telnet_packages" ]; then

    check_result PASS "CIS 2.1.16 Telnet server not installed"

else

    inetd_enabled=$(systemctl is-enabled inetutils-inetd.service 2>/dev/null || true)
    inetd_active=$(systemctl is-active inetutils-inetd.service 2>/dev/null || true)

    if [ -n "$inetd_enabled" ] &&
       [ -n "$inetd_active" ] &&
       [[ "$inetd_enabled" != *enabled* ]] &&
       [[ "$inetd_active" != active* ]]; then

        check_result PASS "CIS 2.1.16 Telnet server services"

    else

        check_result FAIL "CIS 2.1.16 Telnet server services"

        echo "Szczegoly kontroli Telnet:" | tee -a "$REPORT"
        echo "Zainstalowane pakiety:" | tee -a "$REPORT"
        echo "$telnet_packages" | tee -a "$REPORT"
        echo "inetutils-inetd enabled: ${inetd_enabled:-brak wyniku}" | tee -a "$REPORT"
        echo "inetutils-inetd active: ${inetd_active:-brak wyniku}" | tee -a "$REPORT"

    fi
fi

# CIS 3.3.1.6 - icmp_ignore_bogus_error_responses

runtime_value=$(sysctl -n net.ipv4.icmp_ignore_bogus_error_responses 2>/dev/null || true)

persistent_value=""
persistent_file=""

systemdsysctl=$(readlink -e /lib/systemd/systemd-sysctl 2>/dev/null ||
                readlink -e /usr/lib/systemd/systemd-sysctl 2>/dev/null || true)

if [ -n "$systemdsysctl" ]; then

    sysctl_files=()

    # UFW configuration
    if [ -f /etc/default/ufw ]; then
        ufw_file=$(awk -F= '/^[[:space:]]*IPT_SYSCTL=/ {print $2; exit}' /etc/default/ufw | xargs)

        if [ -n "$ufw_file" ]; then
            ufw_file=$(readlink -e "$ufw_file" 2>/dev/null || true)
            [ -n "$ufw_file" ] && sysctl_files+=("$ufw_file")
        fi
    fi

    sysctl_files+=(/etc/sysctl.conf)

    # Files read by systemd-sysctl
    while IFS= read -r config_header; do
        config_file="${config_header#\# }"
        config_file=$(readlink -e "$config_file" 2>/dev/null || true)

        [ -n "$config_file" ] || continue

        already_added=0

        for existing_file in "${sysctl_files[@]}"; do
            if [ "$existing_file" = "$config_file" ]; then
                already_added=1
                break
            fi
        done

        if [ "$already_added" -eq 0 ]; then
            sysctl_files+=("$config_file")
        fi

    done < <("$systemdsysctl" --cat-config 2>/dev/null | tac | grep -Pio '^\h*#\h*/[^#\n\r\h]+\.conf\b')

    # Find the first effective persistent setting
    for config_file in "${sysctl_files[@]}"; do
        [ -r "$config_file" ] || continue

        setting=$(grep -Pio '^\h*net\.ipv4\.icmp_ignore_bogus_error_responses\h*=\h*\H+\b' "$config_file" 2>/dev/null | tail -n 1)

        if [ -n "$setting" ]; then
            persistent_value=$(printf '%s\n' "$setting" | cut -d= -f2 | xargs)
            persistent_file="$config_file"
            break
        fi
    done
fi

if [ "$runtime_value" = "1" ] && [ "$persistent_value" = "1" ]; then

    check_result PASS "CIS 3.3.1.6 icmp_ignore_bogus_error_responses"

else

    check_result FAIL "CIS 3.3.1.6 icmp_ignore_bogus_error_responses"

    echo "Szczegoly kontroli:" | tee -a "$REPORT"
    echo "Wartosc runtime: ${runtime_value:-brak}" | tee -a "$REPORT"
    echo "Wartosc trwala: ${persistent_value:-brak}" | tee -a "$REPORT"
    echo "Plik konfiguracyjny: ${persistent_file:-nie znaleziono}" | tee -a "$REPORT"

fi

# CIS 3.3.1.7 - icmp_echo_ignore_broadcasts

runtime_value=$(sysctl -n net.ipv4.icmp_echo_ignore_broadcasts 2>/dev/null || true)

persistent_value=""
persistent_file=""

systemdsysctl=$(readlink -e /lib/systemd/systemd-sysctl 2>/dev/null ||
                readlink -e /usr/lib/systemd/systemd-sysctl 2>/dev/null || true)

if [ -n "$systemdsysctl" ]; then

    sysctl_files=()

    # UFW configuration
    if [ -f /etc/default/ufw ]; then
        ufw_file=$(awk -F= '/^[[:space:]]*IPT_SYSCTL=/ {print $2; exit}' /etc/default/ufw | xargs)

        if [ -n "$ufw_file" ]; then
            ufw_file=$(readlink -e "$ufw_file" 2>/dev/null || true)
            [ -n "$ufw_file" ] && sysctl_files+=("$ufw_file")
        fi
    fi

    sysctl_files+=(/etc/sysctl.conf)

    # Files read by systemd-sysctl
    while IFS= read -r config_header; do
        config_file="${config_header#\# }"
        config_file=$(readlink -e "$config_file" 2>/dev/null || true)

        [ -n "$config_file" ] || continue

        already_added=0

        for existing_file in "${sysctl_files[@]}"; do
            if [ "$existing_file" = "$config_file" ]; then
                already_added=1
                break
            fi
        done

        if [ "$already_added" -eq 0 ]; then
            sysctl_files+=("$config_file")
        fi

    done < <("$systemdsysctl" --cat-config 2>/dev/null | tac | grep -Pio '^\h*#\h*/[^#\n\r\h]+\.conf\b')

    # Find the first effective persistent setting
    for config_file in "${sysctl_files[@]}"; do
        [ -r "$config_file" ] || continue

        setting=$(grep -Pio '^\h*net\.ipv4\.icmp_echo_ignore_broadcasts\h*=\h*\H+\b' "$config_file" 2>/dev/null | tail -n 1)

        if [ -n "$setting" ]; then
            persistent_value=$(printf '%s\n' "$setting" | cut -d= -f2 | xargs)
            persistent_file="$config_file"
            break
        fi
    done
fi

if [ "$runtime_value" = "1" ] && [ "$persistent_value" = "1" ]; then

    check_result PASS "CIS 3.3.1.7 icmp_echo_ignore_broadcasts"

else

    check_result FAIL "CIS 3.3.1.7 icmp_echo_ignore_broadcasts"

    echo "Szczegoly kontroli:" | tee -a "$REPORT"
    echo "Wartosc runtime: ${runtime_value:-brak}" | tee -a "$REPORT"
    echo "Wartosc trwala: ${persistent_value:-brak}" | tee -a "$REPORT"
    echo "Plik konfiguracyjny: ${persistent_file:-nie znaleziono}" | tee -a "$REPORT"

fi

# CIS 3.3.1.8 - IPv4 accept_redirects

runtime_value=$(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null)

if [ "$runtime_value" = "0" ] &&
   grep -RqsE '^[[:space:]]*net\.ipv4\.conf\.all\.accept_redirects[[:space:]]*=[[:space:]]*0([[:space:]]|$)' /etc/sysctl.conf /etc/sysctl.d /usr/lib/sysctl.d /lib/sysctl.d /etc/ufw/sysctl.conf 2>/dev/null; then
    check_result PASS "CIS 3.3.1.8 accept_redirects"
else
    check_result FAIL "CIS 3.3.1.8 accept_redirects"
fi

# CIS 3.3.1.14 - accept_source_route

runtime_value=$(sysctl -n net.ipv4.conf.all.accept_source_route 2>/dev/null || true)

persistent_value=""
persistent_file=""

systemdsysctl=$(readlink -e /lib/systemd/systemd-sysctl 2>/dev/null ||
                readlink -e /usr/lib/systemd/systemd-sysctl 2>/dev/null || true)

if [ -n "$systemdsysctl" ]; then

    sysctl_files=()

    # UFW configuration
    if [ -f /etc/default/ufw ]; then
        ufw_file=$(awk -F= '/^[[:space:]]*IPT_SYSCTL=/ {print $2; exit}' /etc/default/ufw | xargs)

        if [ -n "$ufw_file" ]; then
            ufw_file=$(readlink -e "$ufw_file" 2>/dev/null || true)
            [ -n "$ufw_file" ] && sysctl_files+=("$ufw_file")
        fi
    fi

    sysctl_files+=(/etc/sysctl.conf)

    # Files read by systemd-sysctl
    while IFS= read -r config_header; do
        config_file="${config_header#\# }"
        config_file=$(readlink -e "$config_file" 2>/dev/null || true)

        [ -n "$config_file" ] || continue

        already_added=0

        for existing_file in "${sysctl_files[@]}"; do
            if [ "$existing_file" = "$config_file" ]; then
                already_added=1
                break
            fi
        done

        if [ "$already_added" -eq 0 ]; then
            sysctl_files+=("$config_file")
        fi

    done < <("$systemdsysctl" --cat-config 2>/dev/null | tac | grep -Pio '^\h*#\h*/[^#\n\r\h]+\.conf\b')

    # Find the first effective persistent setting
    for config_file in "${sysctl_files[@]}"; do
        [ -r "$config_file" ] || continue

        setting=$(grep -Pio '^\h*net\.ipv4\.conf\.all\.accept_source_route\h*=\h*\H+\b' "$config_file" 2>/dev/null | tail -n 1)

        if [ -n "$setting" ]; then
            persistent_value=$(printf '%s\n' "$setting" | cut -d= -f2 | xargs)
            persistent_file="$config_file"
            break
        fi
    done
fi

if [ "$runtime_value" = "0" ] && [ "$persistent_value" = "0" ]; then

    check_result PASS "CIS 3.3.1.14 accept_source_route"

else

    check_result FAIL "CIS 3.3.1.14 accept_source_route"

    echo "Szczegoly kontroli:" | tee -a "$REPORT"
    echo "Wartosc runtime: ${runtime_value:-brak}" | tee -a "$REPORT"
    echo "Wartosc trwala: ${persistent_value:-brak}" | tee -a "$REPORT"
    echo "Plik konfiguracyjny: ${persistent_file:-nie znaleziono}" | tee -a "$REPORT"

fi

# CIS 3.3.1.18 - tcp_syncookies

runtime_value=$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || true)

persistent_value=""
persistent_file=""

systemdsysctl=$(readlink -e /lib/systemd/systemd-sysctl 2>/dev/null ||
                readlink -e /usr/lib/systemd/systemd-sysctl 2>/dev/null || true)

if [ -n "$systemdsysctl" ]; then

    sysctl_files=()

    # UFW configuration
    if [ -f /etc/default/ufw ]; then
        ufw_file=$(awk -F= '/^[[:space:]]*IPT_SYSCTL=/ {print $2; exit}' /etc/default/ufw | xargs)

        if [ -n "$ufw_file" ]; then
            ufw_file=$(readlink -e "$ufw_file" 2>/dev/null || true)
            [ -n "$ufw_file" ] && sysctl_files+=("$ufw_file")
        fi
    fi

    sysctl_files+=(/etc/sysctl.conf)

    # Files read by systemd-sysctl
    while IFS= read -r config_header; do
        config_file="${config_header#\# }"
        config_file=$(readlink -e "$config_file" 2>/dev/null || true)

        [ -n "$config_file" ] || continue

        already_added=0

        for existing_file in "${sysctl_files[@]}"; do
            if [ "$existing_file" = "$config_file" ]; then
                already_added=1
                break
            fi
        done

        if [ "$already_added" -eq 0 ]; then
            sysctl_files+=("$config_file")
        fi

    done < <("$systemdsysctl" --cat-config 2>/dev/null | tac | grep -Pio '^\h*#\h*/[^#\n\r\h]+\.conf\b')

    # Find the first effective persistent setting
    for config_file in "${sysctl_files[@]}"; do
        [ -r "$config_file" ] || continue

        setting=$(grep -Pio '^\h*net\.ipv4\.tcp_syncookies\h*=\h*\H+\b' "$config_file" 2>/dev/null | tail -n 1)

        if [ -n "$setting" ]; then
            persistent_value=$(printf '%s\n' "$setting" | cut -d= -f2 | xargs)
            persistent_file="$config_file"
            break
        fi
    done
fi

if [ "$runtime_value" = "1" ] && [ "$persistent_value" = "1" ]; then

    check_result PASS "CIS 3.3.1.18 tcp_syncookies"

else

    check_result FAIL "CIS 3.3.1.18 tcp_syncookies"

    echo "Szczegoly kontroli:" | tee -a "$REPORT"
    echo "Wartosc runtime: ${runtime_value:-brak}" | tee -a "$REPORT"
    echo "Wartosc trwala: ${persistent_value:-brak}" | tee -a "$REPORT"
    echo "Plik konfiguracyjny: ${persistent_file:-nie znaleziono}" | tee -a "$REPORT"

fi

# CIS 4.1.1 - Ensure ufw is installed

ufw_status=$(dpkg-query -W -f='${db:Status-Status}' ufw 2>/dev/null || true)

if [ "$ufw_status" = "installed" ]; then
    check_result PASS "CIS 4.1.1 UFW installed"
else
    check_result FAIL "CIS 4.1.1 UFW installed"
fi

# CIS 4.1.2 - Ensure ufw service is configured

ufw_enabled=$(systemctl is-enabled ufw.service 2>/dev/null || true)
ufw_active=$(systemctl is-active ufw.service 2>/dev/null || true)
ufw_status=$(sudo ufw status 2>/dev/null | head -n 1 || true)

if [ "$ufw_enabled" = "enabled" ] &&
   [ "$ufw_active" = "active" ] &&
   [ "$ufw_status" = "Status: active" ]; then

    check_result PASS "CIS 4.1.2 UFW service configured"

else

    check_result FAIL "CIS 4.1.2 UFW service configured"

    echo "Szczegoly kontroli UFW:" | tee -a "$REPORT"
    echo "Usluga enabled: ${ufw_enabled:-brak wyniku}" | tee -a "$REPORT"
    echo "Usluga active: ${ufw_active:-brak wyniku}" | tee -a "$REPORT"
    echo "Status zapory: ${ufw_status:-brak wyniku}" | tee -a "$REPORT"

fi

# CIS 4.1.3 - Ensure ufw incoming default is configured

incoming_policy=$(sudo ufw status verbose 2>/dev/null |
    awk -F',' '$1 ~ /Default/ {print $1}')

if printf '%s\n' "$incoming_policy" |
   grep -Eiq '^Default:[[:space:]]*(deny|reject)[[:space:]]+\(incoming\)'; then

    check_result PASS "CIS 4.1.3 UFW incoming default"

else

    check_result FAIL "CIS 4.1.3 UFW incoming default"

    echo "Wykryta polityka ruchu przychodzacego:" | tee -a "$REPORT"
    echo "${incoming_policy:-nie udalo sie odczytac polityki}" | tee -a "$REPORT"

fi

# CIS 5.2.2 - Ensure sudo commands use pty

pty_disabled=$(sudo grep -rPi -- '^\h*Defaults\h+([^#\n\r]+,\h*)?!use_pty\b' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true)

pty_enabled=$(sudo grep -rPi -- '^\h*Defaults\h+([^#\n\r]+,\h*)?use_pty\b' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true)

if [ -z "$pty_disabled" ] && [ -n "$pty_enabled" ]; then

    check_result PASS "CIS 5.2.2 sudo use_pty"

else

    check_result FAIL "CIS 5.2.2 sudo use_pty"

    echo "Szczegoly kontroli sudo:" | tee -a "$REPORT"

    if [ -n "$pty_disabled" ]; then
        echo "Znaleziono ustawienia !use_pty:" | tee -a "$REPORT"
        printf '%s\n' "$pty_disabled" | tee -a "$REPORT"
    fi

    if [ -z "$pty_enabled" ]; then
        echo "Brak jawnego ustawienia Defaults use_pty." | tee -a "$REPORT"
    else
        echo "Znalezione ustawienia use_pty:" | tee -a "$REPORT"
        printf '%s\n' "$pty_enabled" | tee -a "$REPORT"
    fi

fi

# CIS 5.2.3 - Ensure sudo log file exists

# Detect sudo implementation
if dpkg-query -s sudo-rs 2>/dev/null | grep -q '^Status: install ok installed'; then
    sudo_impl="sudo-rs"
else
    sudo_impl="classic sudo"
fi

# Check sudo events in journal
journal_events=$(sudo journalctl -t sudo -t sudo-rs --since="-5min" --no-pager 2>/dev/null | head -20 || true)

# Check sudo events in auth.log
auth_events=$(sudo grep -E '\b(sudo|sudo-rs)\[[0-9]+\]:' /var/log/auth.log 2>/dev/null | tail -5 || true)

# Method A: syslog or journald
if [ -n "$journal_events" ] || [ -n "$auth_events" ]; then

    check_result PASS "CIS 5.2.3 sudo logging"

    echo "Implementacja: $sudo_impl" | tee -a "$REPORT"

    if [ -n "$journal_events" ]; then
        echo "Znaleziono zdarzenia sudo w journald." | tee -a "$REPORT"
    fi

    if [ -n "$auth_events" ]; then
        echo "Znaleziono zdarzenia sudo w auth.log." | tee -a "$REPORT"
    fi

# Method B: classic sudo logfile configuration
elif [ "$sudo_impl" = "classic sudo" ]; then

    sudo_logfile=$(sudo grep -rPsi '^\h*Defaults\h+([^#]+,\h*)?logfile\h*=\h*("|'\'')?\H+("|'\'')?(,\h*\H+\h*)*(#.*)?$' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true)

    if [ -n "$sudo_logfile" ]; then

        check_result PASS "CIS 5.2.3 sudo logging"
        echo "Implementacja: classic sudo" | tee -a "$REPORT"
        echo "Znaleziono konfiguracje logfile:" | tee -a "$REPORT"
        printf '%s\n' "$sudo_logfile" | tee -a "$REPORT"

    else

        check_result FAIL "CIS 5.2.3 sudo logging"
        echo "Nie znaleziono zdarzen sudo ani konfiguracji logfile." | tee -a "$REPORT"

    fi

else

    check_result FAIL "CIS 5.2.3 sudo logging"
    echo "Implementacja: sudo-rs" | tee -a "$REPORT"
    echo "Nie znaleziono zdarzen sudo w journald ani auth.log." | tee -a "$REPORT"

fi

# CIS 5.3.3.1.1 - Password failed attempts lockout

faillock_deny=""
pam_bad_deny=""

if [ -r /etc/security/faillock.conf ] &&
   [ -r /etc/pam.d/common-auth ]; then

    # Check deny value in faillock.conf
    faillock_deny=$(grep -Pi -- '^\h*deny\h*=\h*[1-5]\b' \
        /etc/security/faillock.conf || true)

    # Check invalid deny values in common-auth
    pam_bad_deny=$(grep -Pi -- \
        '^\h*auth\h+(requisite|required|sufficient)\h+pam_faillock\.so\h+([^#\n\r]+\h+)?deny\h*=\h*(0|[6-9]|[1-9][0-9]+)\b' \
        /etc/pam.d/common-auth || true)

    if [ -n "$faillock_deny" ] && [ -z "$pam_bad_deny" ]; then

        check_result PASS "CIS 5.3.3.1.1 Password lockout"

    else

        check_result FAIL "CIS 5.3.3.1.1 Password lockout"

        echo "Szczegoly kontroli blokowania kont:" | tee -a "$REPORT"

        if [ -z "$faillock_deny" ]; then
            echo "Brak prawidlowego ustawienia deny (1-5) w faillock.conf." | tee -a "$REPORT"
        else
            echo "Znalezione ustawienie:" | tee -a "$REPORT"
            printf '%s\n' "$faillock_deny" | tee -a "$REPORT"
        fi

        if [ -n "$pam_bad_deny" ]; then
            echo "Znaleziono nieprawidlowe ustawienia w common-auth:" | tee -a "$REPORT"
            printf '%s\n' "$pam_bad_deny" | tee -a "$REPORT"
        fi

    fi

else

    check_result FAIL "CIS 5.3.3.1.1 Password lockout"
    echo "Brak pliku konfiguracyjnego lub brak uprawnien do odczytu." | tee -a "$REPORT"

fi

# CIS 6.1.1.1.1 - Ensure journald service is active

journald_status=$(systemctl is-active systemd-journald.service 2>/dev/null || true)

if [ "$journald_status" = "active" ]; then

    check_result PASS "CIS 6.1.1.1.1 journald service active"

else

    check_result FAIL "CIS 6.1.1.1.1 journald service active"

    echo "Stan uslugi systemd-journald: ${journald_status:-brak wyniku}" | tee -a "$REPORT"

fi

# CIS 6.1.1.1.6 - Ensure journald Storage is configured

analyze_cmd=$(readlink -e /bin/systemd-analyze 2>/dev/null ||
              readlink -e /usr/bin/systemd-analyze 2>/dev/null || true)

storage_value=""

if [ -n "$analyze_cmd" ]; then

    journald_config=$("$analyze_cmd" cat-config systemd/journald.conf 2>/dev/null || true)

    storage_value=$(printf '%s\n' "$journald_config" | awk '
        /^[[:space:]]*#/ { next }

        {
            line=$0
            sub(/[[:space:]]+[;#].*$/, "", line)

            if (line ~ /^[[:space:]]*\[Journal\][[:space:]]*$/) {
                in_journal=1
                next
            }

            if (line ~ /^[[:space:]]*\[/) {
                in_journal=0
            }

            if (in_journal && line ~ /^[[:space:]]*Storage[[:space:]]*=/) {
                sub(/^[^=]*=[[:space:]]*/, "", line)
                gsub(/[[:space:]]+$/, "", line)
                value=tolower(line)
            }
        }

        END {
            if (value != "") print value
        }
    ')
fi

if [ "$storage_value" = "persistent" ]; then

    check_result PASS "CIS 6.1.1.1.6 journald Storage"

else

    check_result FAIL "CIS 6.1.1.1.6 journald Storage"

    echo "Wykryta wartosc Storage: ${storage_value:-brak jawnego ustawienia}" | tee -a "$REPORT"

fi

# CIS 6.1.2.1 - Ensure rsyslog is installed

rsyslog_status=$(dpkg-query -W -f='${db:Status-Status}' rsyslog 2>/dev/null || true)

if [ "$rsyslog_status" = "installed" ]; then

    check_result PASS "CIS 6.1.2.1 rsyslog installed"

else

    check_result FAIL "CIS 6.1.2.1 rsyslog installed"

fi

# CIS 6.1.2.3 - Ensure rsyslog log file creation mode is configured

rsyslog_modes=$(grep -PsiHn -- '^\h*\$FileCreateMode\h+0[0-7]{3}\b' \
    /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null || true)

if [ -z "$rsyslog_modes" ]; then

    check_result FAIL "CIS 6.1.2.3 rsyslog FileCreateMode"
    echo "Brak prawidlowej dyrektywy FileCreateMode." | tee -a "$REPORT"

else

    invalid_modes=""

    while IFS= read -r line; do

        mode=$(printf '%s\n' "$line" |
            sed -E 's/.*\$FileCreateMode[[:space:]]+(0[0-7]{3}).*/\1/')

        mode_value=$((8#$mode))

        # 0137 represents permission bits not allowed by 0640
        if (( mode_value & 0137 )); then
            invalid_modes+="$line"$'\n'
        fi

    done <<< "$rsyslog_modes"

    if [ -z "$invalid_modes" ]; then

        check_result PASS "CIS 6.1.2.3 rsyslog FileCreateMode"

        echo "Znalezione ustawienia:" | tee -a "$REPORT"
        printf '%s\n' "$rsyslog_modes" | tee -a "$REPORT"

    else

        check_result FAIL "CIS 6.1.2.3 rsyslog FileCreateMode"

        echo "Znaleziono zbyt liberalne uprawnienia:" | tee -a "$REPORT"
        printf '%s\n' "$invalid_modes" | tee -a "$REPORT"

    fi
fi

# CIS 6.3.1 - AIDE packages
if dpkg -s aide >/dev/null 2>&1 &&
   dpkg -s aide-common >/dev/null 2>&1; then
    check_result PASS "CIS 6.3.1 AIDE packages"
else
    check_result FAIL "CIS 6.3.1 AIDE packages"
fi

# CIS 6.3.2 - Ensure filesystem integrity is regularly checked

aide_timer_enabled=$(systemctl is-enabled dailyaidecheck.timer 2>/dev/null || true)
aide_timer_active=$(systemctl is-active dailyaidecheck.timer 2>/dev/null || true)
aide_service_state=$(systemctl is-enabled dailyaidecheck.service 2>/dev/null || true)

if [ "$aide_timer_enabled" = "enabled" ] &&
   [ "$aide_timer_active" = "active" ] &&
   { [ "$aide_service_state" = "static" ] ||
     [ "$aide_service_state" = "enabled" ]; }; then

    check_result PASS "CIS 6.3.2 AIDE scheduled integrity check"

else

    check_result FAIL "CIS 6.3.2 AIDE scheduled integrity check"

    echo "Szczegoly kontroli AIDE:" | tee -a "$REPORT"
    echo "Timer enabled: ${aide_timer_enabled:-brak wyniku}" | tee -a "$REPORT"
    echo "Timer active: ${aide_timer_active:-brak wyniku}" | tee -a "$REPORT"
    echo "Service state: ${aide_service_state:-brak wyniku}" | tee -a "$REPORT"

fi

# CIS 7.1.1 - Ensure access to /etc/passwd is configured

passwd_stat=$(stat -Lc '%a %u %g' /etc/passwd 2>/dev/null || true)

if [ -n "$passwd_stat" ]; then

    read -r passwd_mode passwd_uid passwd_gid <<< "$passwd_stat"

    if [[ "$passwd_mode" =~ ^[0-7]{3,4}$ ]]; then

        mode_value=$((8#$passwd_mode))

        # Check permissions, owner and group
        if (( (mode_value & 07133) == 0 )) &&
           (( mode_value & 0400 )) &&
           [ "$passwd_uid" = "0" ] &&
           [ "$passwd_gid" = "0" ]; then

            check_result PASS "CIS 7.1.1 /etc/passwd permissions"

        else

            check_result FAIL "CIS 7.1.1 /etc/passwd permissions"

        fi

    else

        check_result FAIL "CIS 7.1.1 /etc/passwd permissions"

    fi

    echo "Uprawnienia: $passwd_mode" | tee -a "$REPORT"
    echo "UID wlasciciela: $passwd_uid" | tee -a "$REPORT"
    echo "GID grupy: $passwd_gid" | tee -a "$REPORT"

else

    check_result FAIL "CIS 7.1.1 /etc/passwd permissions"
    echo "Nie udalo sie odczytac uprawnien pliku." | tee -a "$REPORT"

fi

# CIS 7.1.5 - Ensure access to /etc/shadow is configured

shadow_stat=$(stat -Lc '%a %u %g' /etc/shadow 2>/dev/null || true)

if [ -n "$shadow_stat" ]; then

    read -r shadow_mode shadow_uid shadow_gid <<< "$shadow_stat"

    shadow_group_gid=$(getent group shadow | cut -d: -f3)

    if [[ "$shadow_mode" =~ ^[0-7]{3,4}$ ]]; then

        mode_value=$((8#$shadow_mode))

        # Check permissions, owner and group
        if (( (mode_value & 07137) == 0 )) &&
           [ "$shadow_uid" = "0" ] &&
           { [ "$shadow_gid" = "0" ] ||
             { [ -n "$shadow_group_gid" ] &&
               [ "$shadow_gid" = "$shadow_group_gid" ]; }; }; then

            check_result PASS "CIS 7.1.5 /etc/shadow permissions"

        else

            check_result FAIL "CIS 7.1.5 /etc/shadow permissions"

        fi

    else

        check_result FAIL "CIS 7.1.5 /etc/shadow permissions"

    fi

    echo "Uprawnienia: $shadow_mode" | tee -a "$REPORT"
    echo "UID wlasciciela: $shadow_uid" | tee -a "$REPORT"
    echo "GID grupy: $shadow_gid" | tee -a "$REPORT"
    echo "GID grupy shadow: ${shadow_group_gid:-nie znaleziono}" | tee -a "$REPORT"

else

    check_result FAIL "CIS 7.1.5 /etc/shadow permissions"
    echo "Nie udalo sie odczytac uprawnien pliku." | tee -a "$REPORT"

fi

# CIS 7.2.1 - Ensure accounts use shadowed passwords

if [ -r /etc/passwd ]; then

    unshadowed_accounts=$(awk -F: \
        '($2 != "x") { print "User: \"" $1 "\" is not set to shadowed passwords" }' \
        /etc/passwd)

    if [ -z "$unshadowed_accounts" ]; then

        check_result PASS "CIS 7.2.1 Shadowed passwords"

    else

        check_result FAIL "CIS 7.2.1 Shadowed passwords"

        echo "Konta bez hasel shadow:" | tee -a "$REPORT"
        printf '%s\n' "$unshadowed_accounts" | tee -a "$REPORT"

    fi

else

    check_result FAIL "CIS 7.2.1 Shadowed passwords"
    echo "Nie mozna odczytac pliku /etc/passwd." | tee -a "$REPORT"

fi

# CIS 7.2.2 - Ensure /etc/shadow password fields are not empty

empty_passwords=$(sudo awk -F: \
    '($2 == "") { print $1 " does not have a password" }' \
    /etc/shadow 2>/dev/null)

awk_status=$?

if [ "$awk_status" -ne 0 ]; then

    check_result FAIL "CIS 7.2.2 Empty password fields"
    echo "Nie udalo sie odczytac pliku /etc/shadow." | tee -a "$REPORT"

elif [ -z "$empty_passwords" ]; then

    check_result PASS "CIS 7.2.2 Empty password fields"

else

    check_result FAIL "CIS 7.2.2 Empty password fields"

    echo "Konta z pustym polem hasla:" | tee -a "$REPORT"
    printf '%s\n' "$empty_passwords" | tee -a "$REPORT"

fi

# CIS 7.2.5 - Ensure no duplicate UIDs exist

if [ -r /etc/passwd ]; then

    duplicate_uids=$(awk -F: '
    {
        uid_count[$3]++
        uid_users[$3] = (uid_users[$3] == "" ? $1 : uid_users[$3] " " $1)
    }
    END {
        for (uid in uid_count) {
            if (uid_count[uid] > 1) {
                printf "Duplicate UID: \"%s\" Users: \"%s\"\n", uid, uid_users[uid]
            }
        }
    }' /etc/passwd)

    awk_status=$?

    if [ "$awk_status" -ne 0 ]; then

        check_result FAIL "CIS 7.2.5 Duplicate UIDs"
        echo "Nie udalo sie przeanalizowac pliku /etc/passwd." | tee -a "$REPORT"

    elif [ -z "$duplicate_uids" ]; then

        check_result PASS "CIS 7.2.5 Duplicate UIDs"

    else

        check_result FAIL "CIS 7.2.5 Duplicate UIDs"

        echo "Znaleziono powtarzajace sie identyfikatory UID:" | tee -a "$REPORT"
        printf '%s\n' "$duplicate_uids" | tee -a "$REPORT"

    fi

else

    check_result FAIL "CIS 7.2.5 Duplicate UIDs"
    echo "Nie mozna odczytac pliku /etc/passwd." | tee -a "$REPORT"

fi

echo "" >> "$REPORT"
echo "PASS: $pass" | tee -a "$REPORT"
echo "FAIL: $fail" | tee -a "$REPORT"

echo ""
echo "Raport zapisano do pliku: $REPORT"
