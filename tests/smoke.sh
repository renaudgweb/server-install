#!/usr/bin/env bash
#
# Test de fumée de install.sh : toutes les commandes système (sudo, apt-get,
# systemctl, tar, mariadb, crontab, git, curl…) sont simulées. Rien n'est
# installé ni modifié hors d'un dossier temporaire, aucun accès réseau.
# Usage : bash tests/smoke.sh
#
set -o errexit -o nounset -o pipefail

script="$(cd "$(dirname "$0")/.." && pwd)/install.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export STUBS=$tmp/bin CALLS=$tmp/calls STATE=$tmp/state HOME=$tmp/home USB_DIR=$tmp/usb
export PATH=$STUBS:$PATH
mkdir -p "$STUBS" "$STATE" "$HOME" "$USB_DIR/automysqlbackup"
touch "$USB_DIR/backup.tar.gz"
user=$(id -un)

# Faux exécutable : journalise l'appel, simule le strict nécessaire, échoue si
# l'appel contient $FAIL_MATCH. Les commandes root doivent passer par sudo.
cat > "$STUBS/stub" << 'EOF'
#!/usr/bin/env bash
name=${0##*/}
echo "$name $*" >> "$CALLS"
if [[ -n ${FAIL_MATCH:-} && "$name $*" == *"$FAIL_MATCH"* ]]; then
    exit 1
fi
if [[ $name == sudo ]]; then
    # Seules les commandes simulées sont exécutées ; les autres (sed, cp, ln…
    # sur des fichiers système) sont ignorées
    if [[ $(command -v "$1") == "$STUBS"/* ]]; then
        SUDO_STUB=1 exec "$@"
    fi
    case $1 in tee | debconf-set-selections) cat > /dev/null ;; esac
    exit 0
fi
case $name in
    apt-get | systemctl | a2* | tar | chown | mount | setupcon | sshd | mariadb | crontab | \
        nft | cscli | dpkg-* | freshclam | certbot | rkhunter | fail2ban-client | unzip | make | reboot)
        [[ -n ${SUDO_STUB:-} ]] || { echo "$name lancé sans sudo" >&2; exit 1; } ;;
esac
case $name in
    apt-cache)
        if [[ $1 == depends ]]; then
            printf 'php\n  Depends: php8.4\n'
        elif [[ " ${MISSING_PKGS:-} " != *" $2 "* ]]; then
            echo "$2 | 1.0 | http://deb.debian.org/debian trixie/main arm64 Packages"
        fi ;;
    tar) [[ $1 != -xz ]] || cat > /dev/null ;;
    mariadb) cat >> "$STATE/sql" ;;
    crontab)
        if [[ $3 == -l ]]; then
            cat "$STATE/cron.$2" 2> /dev/null
        else
            cat > "$STATE/cron.$2"
        fi ;;
    dpkg-statoverride) [[ $1 != --list ]] ;;
    mountpoint) exit 1 ;;
    curl)
        if [[ $* == *api.github.com* ]]; then
            echo '"tarball_url": "https://example.invalid/phpsysinfo.tar.gz",'
        fi
        while (($#)); do
            [[ $1 != -o ]] || touch "$2"
            shift
        done ;;
    wget)
        for arg; do
            [[ $arg == -* ]] || touch "${arg##*/}"
        done ;;
    git)
        if [[ $1 == clone ]]; then
            mkdir -p "${*: -1}/.git"
        fi ;;
    python3)
        if [[ $1 == -m ]]; then
            venv=${*: -1}
            mkdir -p "$venv/bin"
            ln -sf "$0" "$venv/bin/pip"
        fi ;;
esac
exit 0
EOF
chmod +x "$STUBS/stub"
for c in sudo apt-get apt-cache systemctl a2enmod a2dismod a2ensite a2enconf tar chown mount \
    mountpoint setupcon sshd mariadb crontab nft cscli dpkg-statoverride dpkg-reconfigure \
    freshclam certbot rkhunter fail2ban-client unzip make reboot curl wget git python3 \
    sha256sum logger clear; do
    ln -s stub "$STUBS/$c"
done

fail() {
    echo "ÉCHEC : $*" >&2
    cat "$tmp/out" >&2
    exit 1
}
# Réponses aux questions, une par ligne ; timeout : le script ne doit jamais
# attendre une saisie absente de la liste
run() {
    printf '%s\n' "$@" > "$tmp/answers"
    timeout 60 bash "$script" < "$tmp/answers" > "$tmp/out" 2>&1
}
mariadb_answers=(rootpw dbuser "a'b" mydb)
logianalyzer_answers=(/var/log/syslog from@example.org to@example.org smtp.example.org api-key smtp-pass)

# 1. Installation complète sans erreur, commandes root via sudo, secrets protégés
run y "${mariadb_answers[@]}" "${logianalyzer_answers[@]}" rpi@example.org q || fail "1re exécution (code $?)"
grep -q 'Installation terminée 🚀' "$tmp/out" || fail "résumé de réussite absent"
grep -q '^apt-get .* install .*php8.4-fpm' "$CALLS" || fail "paquets PHP 8.4 non installés"
grep -qF "IDENTIFIED BY 'a''b'" "$STATE/sql" || fail "mot de passe SQL mal échappé"
env_file=$HOME/LogIAnalyzer/.env
[[ $(stat -c %a "$env_file") == 600 ]] || fail ".env non protégé"
grep -q '^AI_API_KEY=api-key$' "$env_file" && grep -q '^SMTP_PASSWORD=smtp-pass$' "$env_file" ||
    fail ".env incomplet"
grep -q '^PATH=/usr/local/sbin' "$STATE/cron.root" || fail "PATH absent de la crontab root"
grep -q 'mailx -s "RPi Clone Log" rpi@example.org' "$STATE/cron.root" || fail "email absent de la crontab root"
grep -q 'nextcloudBot/./reboot.sh' "$STATE/cron.$user" || fail "crontab utilisateur incomplète"

# 2. Relance : pas de tâche cron en double, configuration LogIAnalyzer conservée
#    (aucune question posée), dépôts mis à jour et non re-clonés
: > "$CALLS"
run y "${mariadb_answers[@]}" rpi@example.org q || fail "2e exécution (code $?)"
for f in "$STATE/cron.root" "$STATE/cron.$user"; do
    [[ $(grep -c '^# BEGIN server-install$' "$f") == 1 ]] || fail "bloc cron dupliqué dans $f"
done
grep -q 'from@example.org' "$HOME/LogIAnalyzer/config.ini" || fail "config.ini écrasé"
grep -q 'pull --ff-only' "$CALLS" || fail "clone existant non mis à jour"
! grep -q '^git clone' "$CALLS" || fail "re-clonage d'un dépôt existant"

# 3. Une étape en échec est signalée, les suivantes continuent, code de retour 1 ;
#    un paquet absent de l'OS est écarté de l'installation et signalé
: > "$CALLS"
rc=0
FAIL_MATCH="sudo freshclam" MISSING_PKGS=portsentry run y "${mariadb_answers[@]}" rpi@example.org q || rc=$?
((rc == 1)) || fail "code de retour $rc au lieu de 1"
grep -q 'échecs.*ClamAV' "$tmp/out" || fail "échec de ClamAV absent du résumé"
grep -q 'paquets indisponibles (portsentry)' "$tmp/out" || fail "paquet indisponible non signalé"
! grep -Eq '^apt-get .* install .* portsentry( |$)' "$CALLS" || fail "paquet indisponible installé"
grep -q 'matomo.zip' "$CALLS" || fail "étapes suivantes non exécutées"

echo "OK : tous les scénarios passent"
