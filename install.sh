#!/usr/bin/env bash

#
# Script d'installation de paquets & configuration server Apache2 (Raspberry Pi OS)
# La configuration et les données sont restaurées depuis l'archive de la clé USB.
#

# Quitte le programme si une commande échoue
set -o errexit
# Quitte le programme si variable non definie
set -o nounset
# Quitte le programme si une commande échoue dans un pipe
set -o pipefail

USER=${USER:-$(id -un)}
LOGFILE="$HOME/install-server.log"
# Clé USB contenant backup.tar.gz (surchargeable : USB_DEVICE=/dev/sdb1 ./install.sh)
USB_DEVICE="${USB_DEVICE:-/dev/sda1}"
USB_DIR="${USB_DIR:-/media/$USER/USB}"
BACKUP_ARCHIVE="$USB_DIR/backup.tar.gz"
WEB_DIR=/var/www/html/renaud
# Version PHP par défaut de la distribution, détectée par install_packages
PHP_VERSION=""
# Dossier des téléchargements, créé et supprimé par main
WORK_DIR=""
# Étapes en échec, affichées dans le résumé final
FAILED=()

banner() {
    clear || true
    cat << "EOF"
Renaud G.
Version : 1.0

			           _nnnn_
			          dGGGGMMb     ,""""""""""""""""""".
			         @p~qp~~qMb    | Linux🐧 Server🌐 |
			         M|@||@) M|   _;...................'
			         @,----.JM| -'
			        JS^\__/  qKL
			       dZP        qKRb
			      dZP      📦  qKKb
			     fZP       📥   SMMb
			     HZM            MMMM
			     FqM            MMMM
			   __| ".        |\dS"qML
			   |    `.       | `' \Zq
			  _)      \.___.,|     .'
			  \____   )MMMMMM|   .'
			       `-'       `--'

EOF
    echo "Installation de serveur LAMP    ($LOGFILE)"
    cat << "EOF"
/!\⚠️Bien penser à REBOOT après l'execution de ce script⚠️/!\

EOF
}

# Message horodaté : écran, journal (sortie dupliquée par main) et syslog
log_action() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1"
    logger -t server-install -- "$1"
}

# apt-get sans question. Les fichiers de configuration déjà présents (restaurés
# depuis l'archive) sont conservés au lieu d'être remplacés par ceux des paquets.
apt_get() {
    sudo apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"
}

# Pose la question $1 jusqu'à obtenir une des deux lettres de $2, puis l'affiche en minuscule
ask() {
    local reply letters=${2^^}
    while true; do
        read -rp "$1" reply || return 1
        reply=${reply,,}
        reply=${reply:0:1}
        if [[ -n $reply && $2 == *"$reply"* ]]; then
            echo "$reply"
            return 0
        fi
        echo "⛔️ Entrez ${letters:0:1} ou ${letters:1:1}" >&2
    done
}

# Demande une valeur non vide ($1 : question ; $2 = -s : saisie masquée) et l'affiche
read_value() {
    local value=""
    while [[ -z $value ]]; do
        if [[ ${2:-} == -s ]]; then
            read -rsp "$1" value || return 1
            echo >&2
        else
            read -rp "$1" value || return 1
        fi
    done
    printf '%s' "$value"
}

# Chaîne SQL entre apostrophes, antislashs et apostrophes échappés
sql_quote() {
    local s=${1//\\/\\\\}
    printf "'%s'" "${s//\'/\'\'}"
}

# Identifiant SQL (nom de base) entre accents graves
sql_ident() {
    printf '`%s`' "${1//\`/\`\`}"
}

# Fixe « $2=$3 » dans le php.ini $1 : la ligne existante (même commentée) est
# remplacée, sinon elle est ajoutée
set_ini() {
    local file=$1 param=$2 value=$3
    sudo sed -i "s|^ *;*\($param\)=.*|\1=$value|" "$file"
    grep -q "^$param=" "$file" || echo "$param=$value" | sudo tee -a "$file" > /dev/null
}

# Remplace le bloc géré par ce script dans la crontab de l'utilisateur $1 par
# l'entrée standard : relancer le script ne duplique pas les tâches
set_cron_block() {
    local user=$1 current
    current=$(sudo crontab -u "$user" -l 2> /dev/null |
        sed '/^# BEGIN server-install$/,/^# END server-install$/d') || current=""
    {
        [[ -z $current ]] || printf '%s\n' "$current"
        echo "# BEGIN server-install"
        cat
        echo "# END server-install"
    } | sudo crontab -u "$user" -
}

# Clone $1 dans $2, ou met à jour le clone existant (les fichiers locaux sont conservés)
clone_or_update() {
    local url=$1 dest=$2
    if [[ -d $dest/.git ]]; then
        git -C "$dest" pull --ff-only
    else
        rm -rf "$dest"
        git clone --depth 1 "$url" "$dest"
    fi
}

mount_usb() {
    if [[ ! -f $BACKUP_ARCHIVE ]]; then
        sudo mkdir -p "$USB_DIR"
        mountpoint -q "$USB_DIR" || sudo mount -t vfat "$USB_DEVICE" "$USB_DIR"
    fi
    if [[ ! -f $BACKUP_ARCHIVE ]]; then
        log_action "❌ L'archive $BACKUP_ARCHIVE est introuvable !"
        exit 1
    fi
}

# Restaure la configuration et les données en une seule lecture de l'archive (elle
# peut peser plusieurs Go). L'archive est créée sans le « / » initial des chemins.
restore_backup() {
    local home=${HOME#/}
    sudo tar -xzf "$BACKUP_ARCHIVE" -C / \
        "$home/Documents" \
        "etc/default/keyboard" \
        "etc/ssh/sshd_config" \
        "var/www/html" \
        "etc/hosts" \
        "etc/hostname" \
        "etc/apache2/apache2.conf" \
        "etc/apache2/sites-available" \
        "etc/apache2/mods-available/remoteip.conf" \
        "etc/pam.d/sshd" \
        "etc/ssmtp" \
        "etc/fail2ban" \
        "etc/portsentry/portsentry.conf" \
        "etc/default/portsentry" \
        "etc/rkhunter.conf" \
        "etc/modsecurity/modsecurity.conf" \
        "etc/apache2/conf.d/security" \
        "etc/apache2/conf-available/security.conf" \
        "etc/cron.daily/00logwatch" \
        "etc/logwatch/conf/logwatch.conf" \
        "etc/default/automysqlbackup" \
        "etc/motd" \
        "etc/clamav/clamd.conf" \
        "etc/clamav/freshclam.conf" \
        "etc/nftables.conf" \
        "etc/phpmyadmin/.htpasswd" \
        "usr/local/bin/update-geoallow.sh" \
        "usr/local/bin/nft-safe-reload.sh" \
        "$home/scriptBackup" \
        "$home/exeBackup.sh" \
        "$home/.bashrc" \
        "$home/.bash_history" \
        "$home/datanextcloud"
}

install_packages() {
    sudo apt-get update
    apt_get upgrade

    # PHP de la distribution (8.2 sous bookworm, 8.4 sous trixie) : pas de dépôt
    # tiers, et les paquets php-* sans version (phpMyAdmin…) restent cohérents
    PHP_VERSION=$(apt-cache depends php |
        awk '$1 == "Depends:" && $2 ~ /^php[0-9.]+$/ && !n++ { print substr($2, 4) }')
    if [[ -z $PHP_VERSION ]]; then
        log_action "❌ Version PHP par défaut introuvable (apt-cache depends php)"
        exit 1
    fi
    log_action "PHP $PHP_VERSION (version de la distribution)"

    local p available=() missing=() packages=(
        apache2 libapache2-mod-security2 libapache2-mod-evasive modsecurity-crs
        "php$PHP_VERSION"-{fpm,cli,opcache,curl,mbstring,zip,xml,gd,bcmath,mysql,intl}
        php-apcu php-redis php-imagick php-mcrypt
        mariadb-server automysqlbackup phpmyadmin redis-server
        certbot python3-certbot-apache
        nftables unattended-upgrades apt-listchanges
        fail2ban portsentry rkhunter lynis libpam-tmpdir clamav clamav-daemon logwatch
        ssmtp bsd-mailx ntp ntpdate
        git wget curl unzip ca-certificates build-essential python3-pip python3-venv python3-dev
        bmon htop ccze debootstrap
    )
    # Un paquet absent de cette version de l'OS est signalé, sans bloquer les autres
    for p in "${packages[@]}"; do
        if [[ -n $(apt-cache madison "$p") ]]; then
            available+=("$p")
        else
            missing+=("$p")
        fi
    done
    if ((${#missing[@]})); then
        log_action "⚠️ Paquets indisponibles sur cette version de l'OS, ignorés : ${missing[*]}"
        FAILED+=("paquets indisponibles (${missing[*]})")
    fi
    apt_get install "${available[@]}"
}

# sshd_config vient de l'archive : il est vérifié avant le redémarrage pour ne
# pas perdre l'accès SSH
restart_ssh() {
    sudo sshd -t
    sudo systemctl restart ssh
}

# Bibliothèque de l'afficheur TM1637 (cpuTemp.py, lancé par la crontab root).
# venv dédié : pip refuse d'installer hors venv (PEP 668) ; il voit les paquets système.
install_wiringpi() {
    local venv=$HOME/Documents/tm1637/venv
    python3 -m venv --system-site-packages "$venv"
    "$venv/bin/pip" install wiringpi
}

# Version magnific0 (/usr/local/sbin) : la crontab utilise sa syntaxe « -a -d -u »,
# que la version Debian (1.1a, absente de trixie) ne comprend pas
install_wondershaper() {
    clone_or_update https://github.com/magnific0/wondershaper.git "$HOME/wondershaper"
    sudo make -C "$HOME/wondershaper" install
}

# Équivalent SQL de mysql_secure_installation. root garde l'accès par socket
# (sudo mariadb) et reçoit un mot de passe (phpMyAdmin). Aucun secret en argument.
secure_mariadb() {
    local root_password new_user new_user_password database_name
    root_password=$(read_value "Entrez le mot de passe root pour MariaDB : " -s)
    new_user=$(read_value "Entrez le nom du nouvel utilisateur : ")
    new_user_password=$(read_value "Entrez le mot de passe pour le nouvel utilisateur : " -s)
    database_name=$(read_value "Entrez le nom de la base de données : ")
    sudo mariadb << SQL
ALTER USER 'root'@'localhost' IDENTIFIED VIA unix_socket OR mysql_native_password USING PASSWORD($(sql_quote "$root_password"));
DELETE FROM mysql.global_priv WHERE User = '';
DELETE FROM mysql.global_priv WHERE User = 'root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');
DROP DATABASE IF EXISTS test;
CREATE DATABASE IF NOT EXISTS $(sql_ident "$database_name");
CREATE USER IF NOT EXISTS $(sql_quote "$new_user")@'localhost' IDENTIFIED BY $(sql_quote "$new_user_password");
GRANT ALL PRIVILEGES ON $(sql_ident "$database_name").* TO $(sql_quote "$new_user")@'localhost';
FLUSH PRIVILEGES;
SQL
}

# Le paquet charge déjà /etc/modsecurity/*.conf et les règles CRS (security2.conf) :
# les inclure une seconde fois duplique les règles et Apache refuse de démarrer
setup_modsecurity() {
    if grep -qs 'IncludeOptional /etc/modsecurity' /etc/apache2/apache2.conf; then
        log_action "⚠️ apache2.conf (archive) inclut encore /etc/modsecurity : retirez ce bloc, il fait doublon avec security2.conf"
    fi
    sudo a2enmod security2
    sudo a2enconf security
}

# PHP-FPM avec mpm_event (pas de mod_php) ; réglages opcache pour Nextcloud
setup_php() {
    local fpm=/etc/php/$PHP_VERSION/fpm/php.ini cli=/etc/php/$PHP_VERSION/cli/php.ini ini
    for ini in "$fpm" "$cli"; do
        set_ini "$ini" opcache.memory_consumption 256
        set_ini "$ini" opcache.interned_strings_buffer 32
    done
    set_ini "$fpm" opcache.enable 1
    set_ini "$fpm" opcache.enable_cli 1
    set_ini "$fpm" opcache.max_accelerated_files 10000
    set_ini "$fpm" opcache.revalidate_freq 1
    set_ini "$fpm" opcache.save_comments 1

    if [[ -e /etc/apache2/mods-enabled/php$PHP_VERSION.load ]]; then
        sudo a2dismod "php$PHP_VERSION"
    fi
    sudo a2dismod mpm_prefork
    sudo a2enmod mpm_event ssl headers env dir mime rewrite setenvif proxy_fcgi remoteip evasive
    sudo a2enconf "php$PHP_VERSION-fpm"
    sudo a2ensite renaud default-ssl
    sudo chown -R "$USER":www-data /var/www/html/
    sudo systemctl restart "php$PHP_VERSION-fpm" apache2
}

setup_unattended_upgrades() {
    echo "unattended-upgrades unattended-upgrades/enable_auto_updates boolean true" |
        sudo debconf-set-selections
    sudo dpkg-reconfigure -f noninteractive unattended-upgrades
}

# Pare-feu : /etc/nftables.conf et les scripts GeoAllow viennent de l'archive. La
# syntaxe est vérifiée avant chargement : un fichier invalide ne coupe pas l'accès.
setup_nftables() {
    sudo chmod +x /usr/local/bin/update-geoallow.sh /usr/local/bin/nft-safe-reload.sh
    sudo /usr/local/bin/update-geoallow.sh
    sudo nft -c -f /etc/nftables.conf
    sudo nft -f /etc/nftables.conf
    sudo systemctl enable nftables
}

# Dépôt officiel CrowdSec : le script est téléchargé (curl -f) avant d'être exécuté
install_crowdsec() {
    curl -fsSL -o "$WORK_DIR/crowdsec-repo.sh" https://install.crowdsec.net
    sudo sh "$WORK_DIR/crowdsec-repo.sh"
    apt_get install crowdsec crowdsec-firewall-bouncer-nftables
    sudo cscli collections install crowdsecurity/sshd
    sudo cscli collections install crowdsecurity/apache2
    sudo systemctl enable crowdsec crowdsec-firewall-bouncer
    sudo systemctl restart crowdsec crowdsec-firewall-bouncer
}

# Droits de sSMTP enregistrés dans dpkg (conservés aux mises à jour) et appliqués
setup_ssmtp() {
    local mode path
    while read -r mode path; do
        sudo dpkg-statoverride --list "$path" > /dev/null ||
            sudo dpkg-statoverride --update --add root mail "$mode" "$path"
    done << EOF
2711 /usr/sbin/ssmtp
0750 /etc/ssmtp
0640 /etc/ssmtp/ssmtp.conf
0644 /etc/ssmtp/revaliases
EOF
}

setup_fail2ban() {
    # Vérifie la configuration restaurée (dont le filtre phpmyadmin) avant de redémarrer
    sudo fail2ban-client -t
    sudo systemctl restart fail2ban
}

update_rkhunter() {
    # Code 2 : mises à jour téléchargées et installées (0 : aucune ; 1 : erreur)
    sudo rkhunter --update || [[ $? -eq 2 ]]
    sudo rkhunter --propupdate
}

# Code de Nextcloud ; config.php et datanextcloud viennent de l'archive
install_nextcloud() {
    cd "$WORK_DIR"
    wget -q https://download.nextcloud.com/server/releases/latest.zip{,.sha256}
    if ! sha256sum -c --quiet latest.zip.sha256; then
        log_action "❌ latest.zip : somme SHA-256 incorrecte, téléchargement corrompu"
        return 1
    fi
    sudo unzip -qo latest.zip -d /var/www/html
    sudo chown -R www-data:www-data /var/www/html/nextcloud
    sudo chown www-data:www-data "$HOME/datanextcloud"
}

setup_clamav() {
    # freshclam échoue tant que le service clamav-freshclam tient son verrou
    sudo systemctl stop clamav-freshclam
    sudo freshclam
    sudo systemctl enable --now clamav-freshclam clamav-daemon
}

install_matomo() {
    cd "$WORK_DIR"
    wget -q https://builds.matomo.org/matomo.zip \
        https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-City.mmdb
    sudo unzip -qo matomo.zip -d "$WEB_DIR"
    sudo mv GeoLite2-City.mmdb "$WEB_DIR/matomo/misc/"
    sudo chown -R www-data:www-data "$WEB_DIR/matomo"
}

# Dernière release ; la configuration existante (phpsysinfo.ini) est conservée
install_phpsysinfo() {
    local dest=$WEB_DIR/phpsysinfo url
    url=$(curl -fsSL https://api.github.com/repos/phpsysinfo/phpsysinfo/releases/latest |
        grep '"tarball_url"' | cut -d '"' -f 4)
    if [[ -f $dest/phpsysinfo.ini ]]; then
        sudo cp "$dest/phpsysinfo.ini" "$WORK_DIR/"
    fi
    sudo rm -rf "$dest"
    sudo mkdir -p "$dest"
    curl -fsSL "$url" | sudo tar -xz --strip-components=1 -C "$dest"
    if [[ -f $WORK_DIR/phpsysinfo.ini ]]; then
        sudo cp "$WORK_DIR/phpsysinfo.ini" "$dest/"
    else
        sudo cp "$dest/phpsysinfo.ini.new" "$dest/phpsysinfo.ini"
    fi
    sudo chown -R www-data:www-data "$dest"
}

# Fork maintenu (billw2/rpi-clone est abandonné depuis 2020)
install_rpiclone() {
    clone_or_update https://github.com/geerlingguy/rpi-clone.git "$HOME/rpi-clone"
    sudo cp "$HOME/rpi-clone/rpi-clone" "$HOME/rpi-clone/rpi-clone-setup" /usr/local/sbin/
}

# Analyse des journaux par IA, en service systemd. La configuration n'est demandée
# qu'à la première installation : un .env existant garde config.ini et les secrets.
install_logianalyzer() {
    local dir=$HOME/LogIAnalyzer log_files email_sender email_receiver smtp_server ai_api_key smtp_password
    clone_or_update https://github.com/renaudgweb/LogIAnalyzer.git "$dir"
    python3 -m venv "$dir/venv"
    "$dir/venv/bin/pip" install -r "$dir/requirements.txt"

    if [[ ! -f $dir/.env ]]; then
        log_files=$(read_value "Entrez les chemins des fichiers logs (séparés par des virgules) : ")
        email_sender=$(read_value "Entrez l'adresse email de l'expéditeur : ")
        email_receiver=$(read_value "Entrez l'adresse email du destinataire : ")
        smtp_server=$(read_value "Entrez le serveur SMTP : ")
        ai_api_key=$(read_value "Entrez la clé API IA : " -s)
        smtp_password=$(read_value "Entrez le mot de passe SMTP : " -s)
        cat > "$dir/config.ini" << EOF
[Settings]
log_files = $log_files
email_sender = $email_sender
email_receiver = $email_receiver
smtp_server = $smtp_server
smtp_port = 587
log_check_interval = 300
ai_temperature = 0.5
ai_max_tokens = 4096
daily_report_file = /var/log/log_analyzer_daily_report.txt
EOF
        # Secrets lisibles par le seul propriétaire dès la création du fichier
        (
            umask 077
            printf 'AI_API_KEY=%s\nSMTP_PASSWORD=%s\n' "$ai_api_key" "$smtp_password" > "$dir/.env"
        )
    fi

    sudo tee /etc/systemd/system/logianalyzer.service > /dev/null << EOF
[Unit]
Description=Surveillance des logs avec IA
After=network.target

[Service]
User=root
WorkingDirectory=$dir
ExecStart=$dir/venv/bin/python $dir/logianalyzer.py
Restart=always

[Install]
WantedBy=multi-user.target
EOF
    sudo systemctl daemon-reload
    sudo systemctl enable --now logianalyzer
}

setup_crontabs() {
    local email=""
    # L'adresse est écrite dans une tâche root : seuls les caractères d'un email sont admis
    until [[ $email =~ ^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+$ ]]; do
        email=$(read_value "Entrez l'adresse email du destinataire de log RPI Clone : ")
    done

    set_cron_block "$USER" << EOF
SHELL=/bin/bash
# Reboot Notification via Nextcloud Talk
@reboot $HOME/Documents/nextcloudBot/./reboot.sh
# CPU high usage Notification (every 5min)
*/5 * * * * $HOME/Documents/nextcloudBot/./cpu.sh
# RAM Memory high usage Notification (every 5min)
*/5 * * * * $HOME/Documents/nextcloudBot/./free.sh
# Disk space high usage Notification
@daily $HOME/Documents/nextcloudBot/./disk.sh
# Temperature high usage Notification (every 5min)
*/5 * * * * $HOME/Documents/nextcloudBot/./temp.sh
# Weather NC Talk Bot Notification (All days at 08:35am)
35 8 * * * $HOME/Documents/nextcloudBot/./weather.sh
# Random ISS, ChuckNorris, Weather Notification (all Saturday @ random time of 2h after 18h)
0 18 * * 6 sleep \$(( RANDOM \% 7200 )); $HOME/Documents/nextcloudBot/./random.sh
EOF

    # Le PATH par défaut de cron (/usr/bin:/bin) ne contient ni rpi-clone ni wondershaper
    set_cron_block root << EOF
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# script de sauvegarde du lundi au dimanche à 05h00
00 05 * * 1-7 $HOME/exeBackup.sh
# script de renouvelement certificat SSL 1 fois par mois
@monthly certbot renew --rsa-key-size 4096 --force-renewal
# Script affichage Temperature CPU sur TM1637 au redemarrage
@reboot $HOME/Documents/tm1637/venv/bin/python $HOME/Documents/tm1637/cpuTemp.py
# Disable WiFi
@reboot ip link set wlan0 down
# Start Wondershaper
@reboot wondershaper -a eth0 -d 4096 -u 8192
# RPI Clone tous les lundis à 02h00 du matin
0 2 * * 1 echo "yes" | rpi-clone sdb -v > /var/log/rpi-clone.log 2>&1 && mailx -s "RPi Clone Log" $email < /var/log/rpi-clone.log
# Nextcloud crontab
*/5 * * * * su -s /bin/sh -c "php -f /var/www/html/nextcloud/cron.php --define apc.enable_cli=1" www-data > $HOME/CRON.txt 2>&1
# Mise à jour GeoAllow + rechargement nftables tous les lundis à 04h00
0 4 * * 1 /usr/local/bin/update-geoallow.sh && /usr/local/bin/nft-safe-reload.sh
EOF
}

# Exécute l'étape $1 (commande et arguments suivants) dans un sous-shell (errexit
# actif, « cd » isolé). Un échec est noté dans FAILED sans interrompre la suite.
# Ne pas appeler dans un if, &&, || ou ! : bash y désactive errexit, même dans
# le sous-shell, et une étape en échec continuerait jusqu'au bout.
run_step() {
    local name=$1 rc
    shift
    echo
    log_action "==> $name"
    set +o errexit
    (
        set -o errexit
        "$@"
    )
    rc=$?
    set -o errexit
    if ((rc == 0)); then
        log_action "$name : terminé ✅️"
    else
        log_action "⛔️ $name : échec (code $rc)" >&2
        FAILED+=("$name")
    fi
}

main() {
    if ((EUID == 0)); then
        echo "⛔️ Lancez ce script en utilisateur normal (sans sudo) : il utilise sudo lui-même." >&2
        exit 1
    fi
    # Toute la sortie est aussi écrite dans le journal
    exec > >(tee -a "$LOGFILE") 2>&1

    banner
    local answer
    answer=$(ask "Voulez-vous continuer ? [Y]es✔️, ou [N]o❌ : " yn)
    if [[ $answer == n ]]; then
        echo "Bye 👋"
        exit 0
    fi

    WORK_DIR=$(mktemp -d /var/tmp/server-install.XXXXXX)
    trap 'rm -rf "$WORK_DIR"' EXIT

    # Étapes indispensables : un échec arrête l'installation
    mount_usb
    log_action "Restauration de l'archive $BACKUP_ARCHIVE"
    restore_backup
    log_action "Installation des paquets APT"
    install_packages

    # Étapes indépendantes : un échec est signalé dans le résumé final
    run_step Clavier sudo setupcon
    run_step SSH restart_ssh
    run_step "Apache et MariaDB" sudo systemctl enable --now apache2 mariadb
    run_step wiringpi install_wiringpi
    run_step wondershaper install_wondershaper
    run_step MariaDB secure_mariadb
    run_step phpMyAdmin sudo ln -sfn /usr/share/phpmyadmin "$WEB_DIR/phpmyadmin"
    run_step ModSecurity setup_modsecurity
    run_step PHP setup_php
    run_step unattended-upgrades setup_unattended_upgrades
    run_step nftables setup_nftables
    run_step CrowdSec install_crowdsec
    run_step sSMTP setup_ssmtp
    run_step Fail2Ban setup_fail2ban
    run_step Portsentry sudo systemctl restart portsentry
    run_step RKHunter update_rkhunter
    run_step Logwatch sudo mkdir -p /var/cache/logwatch
    run_step Nextcloud install_nextcloud
    # certbot-auto est abandonné : paquet Debian, renouvellement par certbot.timer.
    # Interactif (choix des domaines), clé RSA 4096 comme auparavant.
    run_step Certbot sudo certbot --apache --key-type rsa --rsa-key-size 4096
    run_step ClamAV setup_clamav
    run_step AutoMySQLBackup cp -r "$USB_DIR/automysqlbackup" "$HOME/"
    run_step Matomo install_matomo
    run_step phpSysInfo install_phpsysinfo
    run_step rpi-clone install_rpiclone
    run_step LogIAnalyzer install_logianalyzer
    run_step Crontabs setup_crontabs

    apt_get autoremove
    apt_get clean

    # Message rappelant les tâches manuelles avec couleur
    printf "\e[31m⚠️ Rappel ⚠️\e[0m\n  \e[33m- Restaurer la base de données\n  - Changer l'ID du bot Nextcloud\e[0m\n"
    if ((${#FAILED[@]})); then
        log_action "Installation terminée avec des échecs ❌ : ${FAILED[*]}"
    else
        log_action "Installation terminée 🚀"
    fi

    answer=$(ask "[R]ebooter ou [Q]uitter ? " rq)
    if [[ $answer == r ]]; then
        sudo reboot
    fi
    echo "Bye 👋"
    [[ ${#FAILED[@]} -eq 0 ]] || exit 1
}

# Exécuté directement (et non chargé avec « source ») : lancer l'installation
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
