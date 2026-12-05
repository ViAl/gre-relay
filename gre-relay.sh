#!/usr/bin/env bash
# gre-relay: российский вход (RU) -> GRE -> сервер AmneziaVPN -> [GRE -> точка выхода] -> интернет.
# Со своего компьютера:  bash gre-relay.sh deploy --entry RU_IP --vpn VPN_IP [--exit EXIT_IP]
# Справка:               bash gre-relay.sh help
set -euo pipefail

SELF=/usr/local/sbin/gre-relay
CONF=/etc/gre-relay.conf
UNIT=/etc/systemd/system/gre-relay.service
SYSCTL_FILE=/etc/sysctl.d/99-gre-relay.conf
RT_TABLE=4211
RT_MARK=0x5a1
RT_RU=4212
MARK_RU=0x5a2
EGRESS_KEYS='WAN|CLIENT_IF|CLIENT_NET|CHECK_CONTAINER|EGRESS[A-Z_]*'
RU_SET=gre_relay_ru
RU_STATE=/var/lib/gre-relay/ru.ipset
RU_URL=https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest
RU_SVC=/etc/systemd/system/gre-relay-ru.service
RU_TIMER=/etc/systemd/system/gre-relay-ru.timer

die() { echo "Ошибка: $*" >&2; exit 1; }
say() { echo "==> $*"; }
warn() { echo "!!  $*" >&2; }

usage() {
    cat <<'EOF'
gre-relay — мост RU-вход -> GRE -> сервер AmneziaVPN [-> точка выхода в интернет].

Со своего компьютера (нужны bash и ssh-доступ под root ко всем серверам):
  bash gre-relay.sh deploy --entry RU_IP --vpn VPN_IP [--exit EXIT_IP | --no-exit]
       [--user root] [--entry-ssh-port 22] [--vpn-ssh-port 22] [--exit-ssh-port 22]
       [--ports "udp:48083 tcp:443"] [--ssh-fwd-port 2222] [--mode gre|direct]
       [--tun-net 10.99.0.0/30] [--egress-tun-net 10.99.1.0/30] [--block-ru | --no-block-ru]
       [--ru-exit RU_EXIT_IP | --no-ru-exit] [--ru-exit-ssh-port 22] [--ru-tun-net 10.99.2.0/30]
       [--ssh-keys-only] [--force] [--yes]
                         --ru-exit: российские сети клиентов выходят через отдельный российский VPS
                         (сервисы в РФ видят российский адрес и работают; без флага — как было)
                         настроить или обновить всю связку; без --exit точка выхода
                         остаётся прежней, --no-exit её выключает, новый --exit меняет;
                         --block-ru: клиентам VPN закрыты российские сети (без флага — как было)
                         --ssh-keys-only: SSH на серверах связки только по ключу
  bash gre-relay.sh harden-ssh --host IP [--port 22] [--user root] [--exempt IP,IP]
                         SSH только по ключу на любом сервере (например, старой точке выхода)
  bash gre-relay.sh check --entry RU_IP --vpn VPN_IP [--exit EXIT_IP] [--user root]
                         состояние всех серверов
  Свои опции ssh (ключ, known_hosts): GRE_RELAY_SSH_OPTS="-i ~/.ssh/key" bash gre-relay.sh ...

С самих серверов (от root):
  bash gre-relay.sh install [--peer VPN_IP] ...      на RU: вход + сервер AmneziaVPN
  gre-relay egress-install [--egress EXIT_IP] ...     на сервере AmneziaVPN: точка выхода
  gre-relay egress-remove [--local-only] [--yes]      выключить точку выхода
  gre-relay ru-update                                 обновить список российских сетей (таймер — раз в неделю)
  gre-relay status                                    состояние этого сервера
  gre-relay mode gre|direct                           на RU: через GRE или простым DNAT
  gre-relay uninstall [--local-only] [--yes]          удалить (с RU — и с сервера AmneziaVPN)
  gre-relay up | down                                 то, что делает systemd-сервис gre-relay
EOF
}

# ---------- работа на сервере (вызывается systemd) ----------

DROPIN_DIR=/etc/systemd/system/docker.service.d
DROPIN=$DROPIN_DIR/gre-relay.conf
NETWORKD_DIR=/etc/systemd/networkd.conf.d
NETWORKD_DROPIN=$NETWORKD_DIR/gre-relay.conf

load_conf() {
    [ -r "$CONF" ] || die "нет $CONF, сначала настройте связку"
    # shellcheck disable=SC1090
    . "$CONF"
    ROLE=${ROLE:-}
    [ "$ROLE" = exit ] && ROLE=vpn
    TUN=${TUN:-gre1}
    MTU=${MTU:-1476}
    MODE=${MODE:-gre}
    EGRESS=${EGRESS:-}
    RUEXIT=${RUEXIT:-}
}

# проверить конфиг до того, как трогать правила: упавший на полпути up не должен оставить дыру
check_conf() {
    local v need
    case "$ROLE" in
        entry) need="WAN LOCAL PUBLIC REMOTE TUN_ADDR PEER_TUN FWD PEER_SSH_PORT SSH_FWD_PORT" ;;
        vpn) need="LOCAL REMOTE TUN_ADDR"
            [ -z "$EGRESS" ] || need+=" WAN CLIENT_IF CLIENT_NET EGRESS_TUN EGRESS_ADDR EGRESS_PEER EGRESS_MTU"
            if [ -n "$RUEXIT" ]; then
                need+=" RUEXIT_TUN RUEXIT_ADDR RUEXIT_PEER RUEXIT_MTU"
                [ "${BLOCK_RU:-0}" = 1 ] || die "в $CONF RUEXIT требует BLOCK_RU=1 (список российских сетей)"
            fi ;;
        egress) need="WAN LOCAL REMOTE TUN_ADDR PEER_TUN" ;;
        *) die "неизвестная роль в $CONF: '$ROLE'" ;;
    esac
    for v in $need; do [ -n "${!v:-}" ] || die "в $CONF не задано $v"; done
    [ "$MODE" = gre ] || [ "$MODE" = direct ] || die "в $CONF неверный MODE: $MODE"
}

ipt() { iptables -w "$@"; }

chain_reset() {
    ipt -t "$1" -N "$2" 2>/dev/null || true
    ipt -t "$1" -F "$2"
    ipt -t "$1" -C "$3" -j "$2" 2>/dev/null || ipt -t "$1" -I "$3" 1 -j "$2"
}

chain_drop() {
    while ipt -t "$1" -D "$3" -j "$2" 2>/dev/null; do :; done
    ipt -t "$1" -F "$2" 2>/dev/null || true
    ipt -t "$1" -X "$2" 2>/dev/null || true
}

gre_available() { modprobe ip_gre 2>/dev/null || [ -d /sys/module/ip_gre ]; }

# name local remote addr/30 mtu
tun_set() {
    gre_available || return 1
    if ip link show "$1" >/dev/null 2>&1; then
        ip tunnel change "$1" mode gre local "$2" remote "$3" ttl 64 || return 1
    else
        ip tunnel add "$1" mode gre local "$2" remote "$3" ttl 64 || return 1
    fi
    ip link set "$1" mtu "$5" || return 1
    ip addr flush dev "$1" || return 1
    ip addr add "$4" dev "$1" || return 1
    ip link set "$1" up
}

# пропускаем GRE от своих; всё, что приходит из туннеля на сам сервер, проходит обычный файрвол хоста
in_reset() {
    ipt -N GRE_RELAY_IN 2>/dev/null || true
    ipt -F GRE_RELAY_IN
    ipt -A GRE_RELAY_IN -p gre -s "$REMOTE" -j ACCEPT
    if [ -n "$EGRESS" ]; then ipt -A GRE_RELAY_IN -p gre -s "$EGRESS" -j ACCEPT; fi
    if [ -n "${RUEXIT:-}" ]; then ipt -A GRE_RELAY_IN -p gre -s "$RUEXIT" -j ACCEPT; fi
    in_jump_place
}

# переход в GRE_RELAY_IN ставится сразу после RKN_GUARD (rkn-guard требует быть первым в INPUT), иначе первым
in_jump_place() {
    local rk ours n
    rk=$(ipt -L INPUT -n --line-numbers | awk '$2 == "RKN_GUARD" {print $1; exit}')
    ours=$(ipt -L INPUT -n --line-numbers | awk '$2 == "GRE_RELAY_IN" {print $1}')
    n=$(wc -w <<<"$ours")
    if [ "$n" = 1 ] && { [ -z "$rk" ] || [ "$ours" -gt "$rk" ]; }; then return 0; fi
    if [ -n "$rk" ]; then ipt -I INPUT "$((rk + 1))" -j GRE_RELAY_IN; else ipt -I INPUT 1 -j GRE_RELAY_IN; fi
    # старые переходы (до RKN_GUARD или лишние) удаляем по номерам с конца
    local keep line
    keep=$(ipt -L INPUT -n --line-numbers | awk -v r="${rk:-0}" '$2 == "GRE_RELAY_IN" && $1 > r {print $1; exit}')
    for line in $(ipt -L INPUT -n --line-numbers | awk '$2 == "GRE_RELAY_IN" {print $1}' | sort -rn); do
        [ "$line" = "$keep" ] || ipt -D INPUT "$line"
    done
}

client_net() {
    if [ -n "${CLIENT_NET:-}" ]; then echo "$CLIENT_NET"; return 0; fi
    ip -4 route show dev "${CLIENT_IF:-amn0}" proto kernel scope link 2>/dev/null | awk '{print $1; exit}'
}

# соединения клиентов, открытые до включения блока, иначе жили бы дальше
flush_client_flows() {
    local net
    net=$(client_net)
    if [ -n "$net" ]; then conntrack -D -s "$net" >/dev/null 2>&1 || true; fi
}

ru_set_ensure() {
    if ! command -v ipset >/dev/null; then
        warn "BLOCK_RU: нет ipset (apt-get install ipset), российские сети НЕ обрабатываются"
        return 1
    fi
    if ! ipset list -n "$RU_SET" >/dev/null 2>&1; then
        if [ -s "$RU_STATE" ]; then
            ipset restore -exist <"$RU_STATE" || { warn "BLOCK_RU: не удалось восстановить $RU_STATE"; return 1; }
        else
            ipset create "$RU_SET" hash:net family inet maxelem 131072 || { warn "BLOCK_RU: ipset не работает (нет модуля ядра?)"; return 1; }
            warn "список российских сетей пуст: выполните gre-relay ru-update"
        fi
    fi
}

# российские сети для клиентов VPN: без RU-выхода — отказ, с RU-выходом — отказ всему, что пытается уйти
# к ним НЕ через туннель RU-выхода (так российские сервисы никогда не видят зарубежный адрес).
# Вторичная защита: сбой здесь не должен ронять туннели, поэтому вызывается в конце up и не через die.
ru_block_apply() {
    if [ "${BLOCK_RU:-0}" != 1 ]; then
        chain_drop filter GRE_RELAY_RU DOCKER-USER
        return 0
    fi
    ru_set_ensure || return 1
    local was_on=0 not_ru="" ifc="${CLIENT_IF:-amn0}"
    if [ -n "${RUEXIT:-}" ]; then not_ru="! -o $RUEXIT_TUN"; fi
    ipt -L GRE_RELAY_RU -n >/dev/null 2>&1 && was_on=1
    # цепочка заменяется одной транзакцией: при перезагрузке правил нет момента, когда она пуста
    {
        echo "*filter"
        echo ":GRE_RELAY_RU - [0:0]"
        ru_exempt_rules GRE_RELAY_RU
        echo "-A GRE_RELAY_RU -i $ifc $not_ru -p tcp -m conntrack --ctstate NEW -m set --match-set $RU_SET dst -j REJECT --reject-with tcp-reset"
        echo "-A GRE_RELAY_RU -i $ifc $not_ru -m conntrack --ctstate NEW -m set --match-set $RU_SET dst -j REJECT --reject-with icmp-admin-prohibited"
        echo "COMMIT"
    } | iptables-restore -w 10 --noflush || { warn "BLOCK_RU: не удалось применить правила"; return 1; }
    ipt -N DOCKER-USER 2>/dev/null || true
    ipt -C FORWARD -j DOCKER-USER 2>/dev/null || ipt -I FORWARD 1 -j DOCKER-USER
    ipt -C DOCKER-USER -j GRE_RELAY_RU 2>/dev/null || ipt -I DOCKER-USER 1 -j GRE_RELAY_RU
    if [ "$was_on" = 0 ]; then flush_client_flows; fi
}

# исключения для обеих цепочек российских сетей (запрет и пометка для RU-выхода)
ru_exempt_rules() {
    local f proto port
    echo "-A $1 -d $REMOTE -j RETURN"
    # DNS не трогаем: у клиента в конфиге может стоять российский резолвер, без него не будет вообще ничего
    echo "-A $1 -p udp --dport 53 -j RETURN"
    echo "-A $1 -p tcp --dport 53 -j RETURN"
    # пакеты сервера AmneziaVPN клиенту с российским адресом после истечения conntrack выглядят как NEW
    for f in ${VPN_PORTS:-}; do
        IFS=: read -r proto port <<<"$f"
        echo "-A $1 -p $proto --sport $port -j RETURN"
    done
}

# RU-выход: новые соединения клиентов к российским сетям метятся и уходят по таблице RT_RU в туннель
# до российского VPS; если туннель лежит — unreachable, а не обход через EXIT или этот сервер
ru_exit_apply() {
    if [ -z "${RUEXIT:-}" ]; then
        chain_drop mangle GRE_RELAY_RUMARK PREROUTING
        ip route flush table "$RT_RU" 2>/dev/null || true
        return 0
    fi
    ru_set_ensure || return 1
    ip route replace unreachable default table "$RT_RU" metric 4000
    if ! tun_set "$RUEXIT_TUN" "$LOCAL" "$RUEXIT" "$RUEXIT_ADDR" "$RUEXIT_MTU"; then
        warn "RU-выход: не удалось поднять туннель $RUEXIT_TUN; российские сайты у клиентов недоступны"
        return 1
    fi
    # ответы из туннеля по обратному маршруту (без метки) смотрели бы в другой туннель
    sysctl -qw "net.ipv4.conf.$RUEXIT_TUN.rp_filter=2"
    ip route replace default via "$RUEXIT_PEER" dev "$RUEXIT_TUN" table "$RT_RU" metric 10
    ip rule add prio 4211 fwmark "$MARK_RU" lookup "$RT_RU"
    # те же исключения, что в цепочке запрета (DNS, адрес входа, ответы AmneziaWG); без cnet — на загрузке amn0 ещё нет
    {
        echo "*mangle"
        echo ":GRE_RELAY_RUMARK - [0:0]"
        ru_exempt_rules GRE_RELAY_RUMARK
        echo "-A GRE_RELAY_RUMARK -i ${CLIENT_IF:-amn0} -m conntrack ! --ctstate DNAT -m set --match-set $RU_SET dst -j MARK --set-mark $MARK_RU"
        echo "COMMIT"
    } | iptables-restore -w 10 --noflush || { warn "RU-выход: не удалось применить пометку"; return 1; }
    ipt -t mangle -C PREROUTING -j GRE_RELAY_RUMARK 2>/dev/null || ipt -t mangle -I PREROUTING 1 -j GRE_RELAY_RUMARK
    ipt -t mangle -A GRE_RELAY_MSS -o "$RUEXIT_TUN" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    ipt -t nat -A GRE_RELAY_POST -o "$RUEXIT_TUN" -j SNAT --to-source "${RUEXIT_ADDR%/*}"
}

ru_units_text() {
    cat <<EOF
[Unit]
Description=gre-relay: обновление списка российских сетей
After=network-online.target gre-relay.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$SELF ru-update
EOF
}

ru_timer_text() {
    cat <<EOF
[Unit]
Description=gre-relay: еженедельное обновление списка российских сетей

[Timer]
OnCalendar=Mon *-*-* 04:20:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
}

# скачать RIPE delegated (страна RU), проверить и атомарно заменить набор; при любой ошибке старый набор остаётся
cmd_ru_update() {
    # --force: при установке, до записи нового конфига (список должен быть готов раньше, чем им начнут пользоваться)
    if [ "${1:-}" != --force ]; then
        load_conf
        [ "$ROLE" = vpn ] || die "ru-update запускается на сервере AmneziaVPN"
        [ "${BLOCK_RU:-0}" = 1 ] || die "блок российских сетей выключен (BLOCK_RU)"
    fi
    local c tmp n cur
    for c in ipset curl python3; do command -v "$c" >/dev/null || die "нужен $c"; done
    tmp=$(mktemp -d)
    # shellcheck disable=SC2064
    trap "rm -rf '$tmp'" EXIT
    curl -fsS --max-time 300 --retry 2 "$RU_URL" -o "$tmp/ripe" || die "не удалось скачать $RU_URL"
    python3 - "$tmp/ripe" >"$tmp/list" <<'PY'
import ipaddress, sys
nets = []
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    f = line.strip().split("|")
    if len(f) > 6 and f[1] == "RU" and f[2] == "ipv4" and f[6] in ("allocated", "assigned"):
        first = ipaddress.IPv4Address(f[3])
        nets.extend(ipaddress.summarize_address_range(first, first + int(f[4]) - 1))
for n in ipaddress.collapse_addresses(nets):
    print(n)
PY
    n=$(wc -l <"$tmp/list" | tr -d ' ')
    cur=$(ipset list "$RU_SET" -t 2>/dev/null | awk '/Number of entries/ {print $4}' || true)
    cur=${cur:-0}
    [ "$n" -gt 3000 ] || die "список подозрительно мал ($n сетей), прежний набор оставлен"
    if [ "$cur" -gt 0 ] && [ $((n * 10)) -lt $((cur * 7)) ]; then
        die "список сократился $cur -> $n (больше чем на 30%), прежний набор оставлен"
    fi
    ipset list -n "$RU_SET" >/dev/null 2>&1 || ipset create "$RU_SET" hash:net family inet maxelem 131072
    ipset create "${RU_SET}_new" hash:net family inet maxelem 131072 -exist
    ipset flush "${RU_SET}_new"
    sed "s/^/add ${RU_SET}_new /" "$tmp/list" | ipset restore -exist
    ipset swap "${RU_SET}_new" "$RU_SET"
    ipset destroy "${RU_SET}_new"
    mkdir -p "$(dirname "$RU_STATE")"
    ipset save "$RU_SET" >"$RU_STATE.tmp"
    mv "$RU_STATE.tmp" "$RU_STATE"
    if [ "$cur" = 0 ]; then flush_client_flows; fi
    say "список российских сетей: $cur -> $n"
}

# kill switch сервера AmneziaVPN: в интернет напрямую уходят только ответы на соединения, пришедшие через DNAT.
# Цепочка не очищается, а доводится до нужного вида: в ней никогда не бывает момента без DROP.
kill_ensure() {
    local want_ret="-o $WAN -m conntrack --ctstate DNAT -j RETURN" want_drop="-o $WAN -j DROP" line spec first
    ipt -N DOCKER-USER 2>/dev/null || true
    ipt -C FORWARD -j DOCKER-USER 2>/dev/null || ipt -I FORWARD 1 -j DOCKER-USER
    ipt -N GRE_RELAY_KILL 2>/dev/null || true
    # shellcheck disable=SC2086
    ipt -C GRE_RELAY_KILL $want_drop 2>/dev/null || ipt -A GRE_RELAY_KILL $want_drop
    first=$(ipt -S GRE_RELAY_KILL | grep '^-A' | head -1)
    if [ "$first" != "-A GRE_RELAY_KILL $want_ret" ]; then
        # shellcheck disable=SC2086
        ipt -I GRE_RELAY_KILL 1 $want_ret
    fi
    ipt -C DOCKER-USER -j GRE_RELAY_KILL 2>/dev/null || ipt -I DOCKER-USER 1 -j GRE_RELAY_KILL
    # лишние правила (старые версии, дубли) удаляем по номерам с конца; первый DROP остаётся всегда
    local i=0 seen_drop=0 nums=() k
    while read -r line; do
        i=$((i + 1))
        spec=${line#-A GRE_RELAY_KILL }
        [ "$i" = 1 ] && [ "$spec" = "$want_ret" ] && continue
        if [ "$spec" = "$want_drop" ] && [ "$seen_drop" = 0 ]; then seen_drop=1; continue; fi
        nums+=("$i")
    done < <(ipt -S GRE_RELAY_KILL | grep '^-A')
    for ((k = ${#nums[@]} - 1; k >= 0; k--)); do ipt -D GRE_RELAY_KILL "${nums[k]}"; done
}

dropin_text() {
    cat <<EOF
[Unit]
After=gre-relay.service

[Service]
ExecStartPre=/bin/sh -c '[ ! -x $SELF ] || $SELF guard'
EOF
}

# systemd-networkd при каждом старте (обновление пакетов) удаляет чужие ip rule — клиенты остаются без интернета
networkd_text() {
    printf '%s\n' '[Network]' 'ManageForeignRoutingPolicyRules=no'
}

# вызывается docker.service перед стартом: нет kill switch — нет Docker
cmd_guard() {
    [ -r "$CONF" ] || exit 0
    load_conf
    [ "$ROLE" = vpn ] && [ -n "$EGRESS" ] || exit 0
    check_conf
    kill_ensure
}

rules_drop() {
    local p
    for p in 4210 4211 4212; do
        while ip rule del prio "$p" 2>/dev/null; do :; done
    done
}

up_entry() {
    local have_tun=1
    tun_set "$TUN" "$LOCAL" "$REMOTE" "$TUN_ADDR" "$MTU" || have_tun=0
    if [ "$have_tun" = 0 ]; then
        [ "$MODE" = direct ] || die "в ядре нет модуля ip_gre, используйте: gre-relay mode direct"
        warn "в ядре нет модуля ip_gre, туннель не поднят"
    fi
    in_reset
    sysctl -qw net.ipv4.ip_forward=1
    local dst out src f proto ext dport
    if [ "$MODE" = gre ]; then
        dst=$PEER_TUN out=$TUN src=${TUN_ADDR%/*}
    else
        dst=$REMOTE out=$WAN src=$LOCAL
    fi
    chain_reset nat GRE_RELAY_PRE PREROUTING
    chain_reset nat GRE_RELAY_POST POSTROUTING
    chain_reset filter GRE_RELAY_FWD FORWARD
    chain_reset mangle GRE_RELAY_MSS FORWARD
    # TCP-пробросы (SSH для приложения AmneziaVPN) перебирают боты; за RU они все придут с одного адреса,
    # поэтому ограничиваем новые подключения здесь, где ещё виден настоящий источник
    for f in $FWD; do
        IFS=: read -r proto ext dport <<<"$f"
        [ "$proto" = tcp ] || continue
        ipt -A GRE_RELAY_FWD -i "$WAN" -o "$out" -d "$dst" -p tcp --dport "$dport" -m conntrack --ctstate NEW \
            -m hashlimit --hashlimit-above 10/minute --hashlimit-burst 20 --hashlimit-mode srcip \
            --hashlimit-name "gre_relay_$dport" -j DROP
    done
    ipt -A GRE_RELAY_FWD -i "$WAN" -o "$out" -d "$dst" -m conntrack --ctstate DNAT -j ACCEPT
    ipt -A GRE_RELAY_FWD -i "$out" -o "$WAN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    if [ "$have_tun" = 1 ]; then
        ipt -t mangle -A GRE_RELAY_MSS -o "$TUN" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    fi
    for f in $FWD; do
        IFS=: read -r proto ext dport <<<"$f"
        ipt -t nat -A GRE_RELAY_PRE -i "$WAN" -d "$LOCAL" -p "$proto" --dport "$ext" -j DNAT --to-destination "$dst:$dport"
        ipt -t nat -A GRE_RELAY_POST -o "$out" -d "$dst" -p "$proto" --dport "$dport" -j SNAT --to-source "$src"
        # старые потоки держат прежний NAT, пока conntrack их не забудет
        conntrack -D -p "$proto" --orig-port-dst "$ext" >/dev/null 2>&1 || true
    done
}

up_vpn() {
    # kill switch первым: если дальше что-то упадёт, клиенты останутся без интернета, а не выйдут с этого IP
    if [ -n "$EGRESS" ]; then kill_ensure; else chain_drop filter GRE_RELAY_KILL DOCKER-USER; fi
    tun_set "$TUN" "$LOCAL" "$REMOTE" "$TUN_ADDR" "$MTU" || warn "в ядре нет модуля ip_gre, туннель с RU не поднят"
    in_reset
    chain_reset mangle GRE_RELAY_MSS FORWARD
    ipt -t mangle -A GRE_RELAY_MSS -o "$TUN" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    rules_drop
    # приоритеты: 4210 ответы клиентам VPN (DNAT) — обычный маршрут; 4211 российские сети — RU-выход;
    # 4212 всё остальное от клиентов — точка выхода
    if [ -n "$EGRESS" ] || [ -n "$RUEXIT" ]; then
        sysctl -qw net.ipv4.ip_forward=1
        chain_reset mangle GRE_RELAY_MARK PREROUTING
        ipt -t mangle -A GRE_RELAY_MARK -i "${CLIENT_IF:-amn0}" -m conntrack --ctstate DNAT -j MARK --set-mark "$RT_MARK"
        ip rule add prio 4210 fwmark "$RT_MARK" lookup main
        chain_reset nat GRE_RELAY_POST POSTROUTING
    else
        chain_drop mangle GRE_RELAY_MARK PREROUTING
        chain_drop nat GRE_RELAY_POST POSTROUTING
    fi
    if [ -n "$EGRESS" ]; then
        tun_set "$EGRESS_TUN" "$LOCAL" "$EGRESS" "$EGRESS_ADDR" "$EGRESS_MTU" || die "не удалось поднять туннель $EGRESS_TUN до точки выхода"
        sysctl -qw "net.ipv4.conf.$EGRESS_TUN.rp_filter=2"
        ip route replace default via "$EGRESS_PEER" dev "$EGRESS_TUN" table "$RT_TABLE" metric 10
        ip route replace unreachable default table "$RT_TABLE" metric 4000
        ip rule add prio 4212 from "$CLIENT_NET" lookup "$RT_TABLE"
        ipt -t mangle -A GRE_RELAY_MSS -o "$EGRESS_TUN" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
        ipt -t nat -A GRE_RELAY_POST -s "$CLIENT_NET" -o "$EGRESS_TUN" -j SNAT --to-source "${EGRESS_ADDR%/*}"
        # потоки, начатые до переключения, сохранили NAT на адрес этого сервера
        conntrack -D -s "$CLIENT_NET" >/dev/null 2>&1 || true
    else
        ip route flush table "$RT_TABLE" 2>/dev/null || true
    fi
    ru_block_apply || true
    ru_exit_apply || true
}

up_egress() {
    tun_set "$TUN" "$LOCAL" "$REMOTE" "$TUN_ADDR" "$MTU" || die "в ядре нет модуля ip_gre"
    in_reset
    sysctl -qw net.ipv4.ip_forward=1
    chain_reset filter GRE_RELAY_FWD FORWARD
    ipt -A GRE_RELAY_FWD -i "$TUN" -o "$WAN" -s "$PEER_TUN" -j ACCEPT
    ipt -A GRE_RELAY_FWD -i "$WAN" -o "$TUN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ipt -A GRE_RELAY_FWD -i "$TUN" -j DROP
    chain_reset nat GRE_RELAY_POST POSTROUTING
    ipt -t nat -A GRE_RELAY_POST -s "$PEER_TUN" -o "$WAN" -j SNAT --to-source "$LOCAL"
    chain_reset mangle GRE_RELAY_MSS FORWARD
    ipt -t mangle -A GRE_RELAY_MSS -o "$TUN" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
}

cmd_up() {
    load_conf
    check_conf
    case "$ROLE" in
        entry) up_entry ;;
        vpn) up_vpn ;;
        egress) up_egress ;;
    esac
}

# down на сервере AmneziaVPN с точкой выхода оставляет kill switch: Docker при этом продолжает работать.
# Снимают его только egress-remove / deploy --no-exit (через up) и uninstall (down full).
cmd_down() {
    load_conf
    chain_drop nat GRE_RELAY_PRE PREROUTING
    chain_drop nat GRE_RELAY_POST POSTROUTING
    chain_drop filter GRE_RELAY_FWD FORWARD
    chain_drop mangle GRE_RELAY_MSS FORWARD
    chain_drop mangle GRE_RELAY_MARK PREROUTING
    chain_drop mangle GRE_RELAY_RUMARK PREROUTING
    if [ "${1:-}" = full ] || [ "$ROLE" != vpn ] || [ -z "$EGRESS" ]; then
        chain_drop filter GRE_RELAY_KILL DOCKER-USER
    fi
    # блок российских сетей тоже переживает stop: Docker и клиенты продолжают работать
    if [ "${1:-}" = full ] || [ "$ROLE" != vpn ]; then chain_drop filter GRE_RELAY_RU DOCKER-USER; fi
    chain_drop filter GRE_RELAY_IN INPUT
    rules_drop
    ip route flush table "$RT_TABLE" 2>/dev/null || true
    ip route flush table "$RT_RU" 2>/dev/null || true
    ip link del "$TUN" 2>/dev/null || true
    if [ -n "${EGRESS_TUN:-}" ]; then ip link del "$EGRESS_TUN" 2>/dev/null || true; fi
    if [ -n "${RUEXIT_TUN:-}" ]; then ip link del "$RUEXIT_TUN" 2>/dev/null || true; fi
}

probe_ssh() {
    local got
    got=$(timeout 8 bash -c 'exec 3<>"/dev/tcp/$1/$2" && head -c 4 <&3' _ "$1" "$2" 2>/dev/null || true)
    [ "$got" = "SSH-" ]
}

egress_ip_seen() {
    [ -n "${CHECK_CONTAINER:-}" ] || return 1
    docker exec "$CHECK_CONTAINER" wget -qO- -T 8 http://api.ipify.org 2>/dev/null
}

cmd_status() {
    load_conf
    case "$ROLE" in
        entry) echo "роль: вход (RU)   режим: $MODE   туннель: $TUN ($TUN_ADDR, MTU $MTU)" ;;
        vpn) echo "роль: сервер AmneziaVPN   туннель с RU: $TUN ($TUN_ADDR, MTU $MTU)" ;;
        egress) echo "роль: точка выхода   туннель: $TUN ($TUN_ADDR, MTU $MTU)" ;;
    esac
    echo "этот сервер: $LOCAL   другая сторона: $REMOTE"
    ip -br addr show "$TUN" 2>/dev/null || echo "$TUN: нет"
    echo "systemd: $(systemctl is-active gre-relay 2>/dev/null || true)"
    if [ "$ROLE" = entry ]; then
        echo "проброс (протокол:порт на RU:порт на сервере): $FWD"
        ipt -t nat -L GRE_RELAY_PRE -nv 2>/dev/null | tail -n +3
        local target=$PEER_TUN
        [ "$MODE" = direct ] && target=$REMOTE
        if probe_ssh "$target" "$PEER_SSH_PORT"; then
            echo "связь: SSH сервера $target:$PEER_SSH_PORT отвечает"
        else
            echo "связь: SSH сервера $target:$PEER_SSH_PORT НЕ отвечает"
        fi
        if [ "$SSH_FWD_PORT" != 0 ]; then
            echo "клиентам: адрес $PUBLIC, в AmneziaVPN сервер добавлять как $PUBLIC:$SSH_FWD_PORT"
        else
            echo "клиентам: адрес $PUBLIC"
        fi
    elif [ "$ROLE" = vpn ]; then
        if [ -z "$EGRESS" ]; then
            echo "точка выхода: нет, клиенты выходят в интернет с этого сервера"
        else
            echo "точка выхода: $EGRESS через $EGRESS_TUN ($EGRESS_ADDR), клиенты: $CLIENT_NET на $CLIENT_IF"
            ip -br addr show "$EGRESS_TUN" 2>/dev/null || echo "$EGRESS_TUN: нет"
            if probe_ssh "$EGRESS_PEER" "${EGRESS_SSH_PORT:-22}"; then
                echo "связь с точкой выхода: есть"
            else
                echo "связь с точкой выхода: НЕТ (клиенты без интернета, kill switch)"
            fi
        fi
        if [ "${BLOCK_RU:-0}" = 1 ] && ! ipt -L GRE_RELAY_RU -n >/dev/null 2>&1; then
            echo "блок российских сетей: включён в $CONF, но НЕ работает (нет цепочки; см. journalctl -u gre-relay)"
        elif [ "${BLOCK_RU:-0}" = 1 ]; then
            local cnt rej
            cnt=$(ipset list "$RU_SET" -t 2>/dev/null | awk '/Number of entries/ {print $4}' || true)
            rej=$(ipt -L GRE_RELAY_RU -nvx 2>/dev/null | awk '/REJECT/ {s += $1} END {print s + 0}' || true)
            echo "блок российских сетей: вкл, сетей в списке: ${cnt:-нет набора}, отклонено соединений: ${rej:-0}"
        else
            echo "блок российских сетей: выкл"
        fi
        if [ -n "$RUEXIT" ]; then
            local ru_pk
            ru_pk=$(ipt -t nat -L GRE_RELAY_POST -nvx 2>/dev/null | awk -v t="$RUEXIT_TUN" '$7 == t {print $1; exit}' || true)
            echo "RU-выход: $RUEXIT через $RUEXIT_TUN ($RUEXIT_ADDR); российские сети уходят туда, соединений с последнего запуска: ${ru_pk:-0}"
            if probe_ssh "$RUEXIT_PEER" "${RUEXIT_SSH_PORT:-22}"; then
                echo "связь с RU-выходом: есть"
            else
                echo "связь с RU-выходом: НЕТ (российские сайты у клиентов не открываются)"
            fi
        fi
        if [ -n "$EGRESS" ] || [ -n "$RUEXIT" ]; then
            local p miss="" rules
            rules=$(ip rule)
            for p in 4210 ${EGRESS:+4212} ${RUEXIT:+4211}; do
                grep -q "^$p:" <<<"$rules" || miss="$miss $p"
            done
            if [ -n "$miss" ]; then
                echo "правила маршрутизации: НЕТ (prio$miss) — клиенты без интернета, исправит: gre-relay up"
            else
                echo "правила маршрутизации: на месте"
            fi
        fi
        local seen
        if seen=$(egress_ip_seen); then echo "клиентов в интернете видно с адреса: $seen"; fi
    fi
}

cmd_mode() {
    local m=${1:-}
    [ "$m" = gre ] || [ "$m" = direct ] || die "режим: gre или direct"
    load_conf
    [ "$ROLE" = entry ] || die "режим меняется только на RU-сервере"
    sed -i "s/^MODE=.*/MODE=$m/" "$CONF"
    systemctl reload-or-restart gre-relay
    say "режим: $m"
    cmd_status
}

unit_text() {
    cat <<EOF
[Unit]
Description=GRE relay (gre-relay)
After=network-online.target netfilter-persistent.service
Wants=network-online.target
Before=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$SELF up
ExecReload=$SELF up
ExecStop=$SELF down

[Install]
WantedBy=multi-user.target
EOF
}

# ---------- установка ----------

ASSUME_YES=0
FORCE=0
LOCAL_ONLY=0
MUX_CLEAN=()

have_tty() { { : </dev/tty; } 2>/dev/null; }

ask() {
    local var=$1 prompt=$2 def=${3:-} ans
    [ -n "${!var:-}" ] && return 0
    if [ "$ASSUME_YES" = 1 ]; then
        printf -v "$var" '%s' "$def"
        return 0
    fi
    have_tty || die "не задано значение ($prompt), а спросить негде: нет терминала"
    read -r -p "$prompt${def:+ [$def]}: " ans </dev/tty
    printf -v "$var" '%s' "${ans:-$def}"
}

confirm() {
    [ "$ASSUME_YES" = 1 ] && return 0
    have_tty || die "нужно подтверждение, а терминала нет (используйте --yes)"
    local ans
    read -r -p "$1 [y/N]: " ans </dev/tty
    # целые слова, а не первая буква: в C-локали «н» и «Д» начинаются с одного байта
    case "$ans" in y | Y | yes | Yes | YES | д | Д | да | Да | ДА) return 0 ;; *) return 1 ;; esac
}

is_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    local o
    for o in "${BASH_REMATCH[@]:1}"; do [ "$o" -le 255 ] || return 1; done
}

is_port() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }

need_ipv4() { is_ipv4 "$1" || die "это не IPv4-адрес: '$1'"; }
need_port() { is_port "$1" || die "плохой порт: '$1'"; }

# список "dev=ip/len ..." содержит ip1 или ip2 не на интерфейсе dev
addrs_have() { tr ' ' '\n' <<<"$1" | grep -v "^$2=" | cut -d= -f2 | cut -d/ -f1 | grep -qxF -e "$3" -e "$4"; }

normalize_ports() {
    local p out=() proto port
    for p in ${1//,/ }; do
        if [[ "$p" =~ ^(udp|tcp):([0-9]+)$ ]]; then
            proto=${BASH_REMATCH[1]} port=${BASH_REMATCH[2]}
        elif [[ "$p" =~ ^[0-9]+$ ]]; then
            proto=udp port=$p
        else
            die "непонятный порт: $p (нужно udp:48083, tcp:443 или просто 48083)"
        fi
        need_port "$port"
        out+=("$proto:$port")
    done
    [ ${#out[@]} -gt 0 ] || die "не задано ни одного порта AmneziaVPN"
    echo "${out[*]}"
}

# сеть /30 -> "IP1 IP2"
tun_pair() {
    [[ "$1" =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.([0-9]+)/30$ ]] || die "сеть туннеля должна быть /30, например 10.99.0.0/30"
    local net3=${BASH_REMATCH[1]} last=${BASH_REMATCH[2]}
    if [ $((last % 4)) != 0 ] || [ "$last" -gt 252 ]; then die "сеть туннеля: последний октет должен делиться на 4"; fi
    echo "$net3.$((last + 1)) $net3.$((last + 2))"
}

min_mtu() {
    local a=${1:-1500} b=${2:-1500}
    [ -n "$a" ] || a=1500
    [ -n "$b" ] || b=1500
    echo $(( (a < b ? a : b) - 24 ))
}

# порты "proto:port", которые слушает этот сервер не только на loopback
listen_ports() {
    ss -Hlnut 2>/dev/null | awk '{
        n = split($5, a, ":"); port = a[n]; addr = substr($5, 1, length($5) - length(port) - 1)
        if (addr ~ /^127\./ || addr ~ /^\[::1\]/ || addr ~ /%lo$/) next
        print $1 ":" port }' | sort -u
}

# выполняется на опрашиваемом сервере
probe_body() {
    local r dev c
    r=$(ip -4 route get 1.1.1.1 2>/dev/null) || true
    dev=$(sed -n 's/.* dev \([^ ]*\).*/\1/p' <<<"$r" | head -1)
    echo "dev=$dev"
    echo "src=$(sed -n 's/.* src \([^ ]*\).*/\1/p' <<<"$r" | head -1)"
    echo "mtu=$(cat "/sys/class/net/$dev/mtu" 2>/dev/null)"
    if modprobe ip_gre 2>/dev/null || [ -d /sys/module/ip_gre ]; then echo gre=yes; else echo gre=no; fi
    for c in iptables conntrack systemctl ss; do
        if command -v "$c" >/dev/null; then echo "has_$c=yes"; else echo "has_$c=no"; fi
    done
    echo "ports=$(docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -i amnezia \
        | grep -oE '0\.0\.0\.0:[0-9]+->[0-9]+/(tcp|udp)' | sed -E 's#0\.0\.0\.0:([0-9]+)->[0-9]+/(tcp|udp)#\2:\1#' | sort -u | tr '\n' ' ')"
    echo "containers=$(docker ps --format '{{.Names}}' 2>/dev/null | grep -i amnezia | tr '\n' ' ')"
    echo "addrs=$(ip -4 -o addr show | awk '{print $2"="$4}' | tr '\n' ' ')"
    echo "listen=$(listen_ports | tr '\n' ' ')"
    echo "cnet=$(ip -4 route show dev amn0 proto kernel scope link 2>/dev/null | awk '{print $1; exit}')"
    if [ -r /etc/gre-relay.conf ]; then
        echo "role=$(sed -n 's/^ROLE=//p' /etc/gre-relay.conf)"
        grep -E '^(WAN|CLIENT_IF|CLIENT_NET|CHECK_CONTAINER|EGRESS[A-Z_]*)=' /etc/gre-relay.conf | sed 's/^/keep=/'
        grep -E '^RUEXIT[A-Z_]*=' /etc/gre-relay.conf | sed 's/^/rukeep=/'
        sed '/^#/d; /^$/d' /etc/gre-relay.conf | grep -vE '^(WAN|CLIENT_IF|CLIENT_NET|CHECK_CONTAINER|EGRESS[A-Z_]*|RUEXIT[A-Z_]*)=' | sed 's/^/base=/'
    fi
    return 0
}

mux_ok() {
    case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) return 1 ;; esac
    return 0
}

mux_cleanup() {
    local m
    for m in "${MUX_CLEAN[@]}"; do ssh -o "ControlPath=${m%%|*}" -O exit "${m#*|}" >/dev/null 2>&1 || true; done
}

# имя хост порт пользователь: SSH_<имя> (опции), DEST_<имя>, SUDO_<имя>
ssh_connect() {
    local name=$1 host=$2 port=$3 user=$4 ctl
    declare -ga "SSH_$name=()"
    local -n opts="SSH_$name"
    # shellcheck disable=SC2206
    opts=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=20 -p "$port" ${GRE_RELAY_SSH_OPTS:-})
    if mux_ok; then
        ctl=$(mktemp -u /tmp/gre-relay-ssh.XXXXXX)
        opts+=(-o ControlMaster=auto -o "ControlPath=$ctl" -o ControlPersist=300)
        MUX_CLEAN+=("$ctl|$user@$host")
        trap mux_cleanup EXIT
    fi
    printf -v "DEST_$name" '%s' "$user@$host"
    printf -v "SUDO_$name" '%s' ""
    printf -v "PORT_$name" '%s' "$port"
    say "подключаюсь к $user@$host:$port"
    if have_tty; then
        ssh "${opts[@]}" "$user@$host" true </dev/tty || die "не удалось подключиться по SSH к $host"
    else
        ssh "${opts[@]}" -o BatchMode=yes "$user@$host" true || die "не удалось подключиться по SSH к $host (без терминала нужен ключ)"
    fi
    if [ "$user" != root ]; then
        rssh "$name" "sudo -n true" 2>/dev/null || die "у $user на $host нет sudo без пароля; используйте root"
        printf -v "SUDO_$name" '%s' "sudo"
    fi
}

rssh() {
    local name=$1
    shift
    # shellcheck disable=SC2178
    local -n opts="SSH_$name"
    local dest_var="DEST_$name"
    ssh "${opts[@]}" "${!dest_var}" "$@"
}

# имя: скрипт из stdin выполнить от root
rrun() {
    local sudo_var="SUDO_$1"
    rssh "$1" "${!sudo_var} bash -s"
}

# цель (local или имя SSH-подключения), префикс переменных
probe() {
    local target=$1 p=$2 out k pk=()
    if [ "$target" = local ]; then
        out=$(probe_body)
    else
        out=$( { declare -f listen_ports probe_body; echo probe_body; } | rrun "$target") || die "не удалось опросить сервер ($target)"
    fi
    for k in dev src mtu gre ports containers addrs listen cnet role; do
        printf -v "${p}_${k^^}" '%s' "$(sed -n "s/^$k=//p" <<<"$out" | head -1)"
    done
    printf -v "${p}_KEEP" '%s' "$(sed -n 's/^keep=//p' <<<"$out")"
    printf -v "${p}_RUKEEP" '%s' "$(sed -n 's/^rukeep=//p' <<<"$out")"
    printf -v "${p}_BASE" '%s' "$(sed -n 's/^base=//p' <<<"$out")"
    local src_var="${p}_SRC"
    [ -n "${!src_var}" ] || die "не удалось определить внешний адрес сервера ($target)"
    grep -qx has_systemctl=yes <<<"$out" || die "на сервере ($target) нет systemd"
    grep -qx has_ss=yes <<<"$out" || pk+=(iproute2)
    grep -qx has_iptables=yes <<<"$out" || pk+=(iptables)
    grep -qx has_conntrack=yes <<<"$out" || pk+=(conntrack)
    if [ ${#pk[@]} -gt 0 ]; then
        say "ставлю пакеты ($target): ${pk[*]}"
        echo "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ${pk[*]} >/dev/null" | run_on "$target" \
            || die "не удалось поставить ${pk[*]} ($target)"
    fi
}

# цель: скрипт из stdin выполнить от root здесь или на сервере
run_on() {
    if [ "$1" = local ]; then bash -s; else rrun "$1"; fi
}

# адрес, с которого сервер-цель видит того, кто к нему подключён
seen_from() {
    local ip
    ip=$(rssh "$1" 'echo "${SSH_CLIENT%% *}"')
    need_ipv4 "$ip"
    echo "$ip"
}

self_file() {
    local f
    f=$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null) \
        || f="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
    [ -r "$f" ] || die "не могу прочитать сам скрипт; сохраните его в файл и запустите: bash gre-relay.sh ..."
    echo "$f"
}

b64() { base64 | tr -d '\n'; }

# цель, файл скрипта; конфиг — из stdin. Один и тот же установочный скрипт выполняется здесь или по SSH.
deploy_to() {
    local target=$1 src_file=$2 conf role block_ru
    conf=$(cat)
    role=$(sed -n 's/^ROLE=//p' <<<"$conf" | head -1)
    block_ru=$(sed -n 's/^BLOCK_RU=//p' <<<"$conf" | head -1)
    {
        echo "set -eo pipefail"
        # пакеты до записи конфига: с BLOCK_RU=1 и без ipset блок молча не заработал бы
        if [ "$role" = vpn ] && [ "$block_ru" = 1 ]; then
            cat <<'EOF'
need=""
for c in ipset curl python3; do command -v $c >/dev/null || need="$need $c"; done
if [ -n "$need" ]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y -qq $need </dev/null >/dev/null 2>&1 || { apt-get update -qq </dev/null >/dev/null 2>&1; apt-get install -y -qq $need </dev/null >/dev/null; }
fi
ipset create gre_relay_probe hash:net -exist && ipset destroy gre_relay_probe || { echo "ipset не работает на этом сервере (нет модуля ядра?)" >&2; exit 1; }
EOF
        fi
        cat <<EOF
echo '$(b64 <"$src_file")' | base64 -d | tr -d '\r' >$SELF.new
[ -s $SELF.new ]
bash -n $SELF.new
chmod 755 $SELF.new
mv $SELF.new $SELF
EOF
        if [ "$role" = vpn ] && [ "$block_ru" = 1 ]; then
            # список — до нового конфига: с пустым набором российский трафик прошёл бы мимо RU-выхода и запрета
            echo "[ -s $RU_STATE ] || $SELF ru-update --force"
        fi
        cat <<EOF
echo '$(printf '%s\n' "$conf" | b64)' | base64 -d | tr -d '\r' >$CONF.new
grep -q '^ROLE=' $CONF.new
mv $CONF.new $CONF
echo '$(unit_text | b64)' | base64 -d >$UNIT
echo net.ipv4.ip_forward=1 >$SYSCTL_FILE
EOF
        if [ "$role" = vpn ]; then
            cat <<EOF
mkdir -p $DROPIN_DIR
echo '$(dropin_text | b64)' | base64 -d >$DROPIN
mkdir -p $NETWORKD_DIR
echo '$(networkd_text | b64)' | base64 -d >$NETWORKD_DROPIN
echo '$(ru_units_text | b64)' | base64 -d >$RU_SVC
echo '$(ru_timer_text | b64)' | base64 -d >$RU_TIMER
EOF
        fi
        cat <<EOF
systemctl daemon-reload
systemctl enable gre-relay >/dev/null 2>&1
systemctl reload-or-restart gre-relay
systemctl is-active gre-relay >/dev/null
EOF
        if [ "$role" = vpn ]; then
            if [ "$block_ru" = 1 ]; then
                echo "systemctl enable --now gre-relay-ru.timer >/dev/null 2>&1"
            else
                echo "systemctl disable --now gre-relay-ru.timer >/dev/null 2>&1 || true"
            fi
        fi
    } | run_on "$target" || die "не удалось установить ($target): systemctl status gre-relay"
}

# цель, команда gre-relay
gr_on() {
    if [ "$1" = local ]; then "$SELF" "${@:2}"; else echo "$SELF ${*:2}" | rrun "$1"; fi
}

# ---------- планирование конфигов ----------
# вход: E_TARGET V_TARGET, PE_* PV_* (опросы), ENTRY_PUBLIC VPN_IP, PORTS SSH_FWD_PORT MODE TUN_NET,
#       VPN_SSH_PORT VPN_USER

net_of() {
    [[ "$1" =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.([0-9]+)/30$ ]] || return 1
    echo "${BASH_REMATCH[1]}.$((BASH_REMATCH[2] - BASH_REMATCH[2] % 4))/30"
}

plan_entry() {
    # повторный запуск: режим, порт SSH и сеть туннеля берутся из текущего конфига RU
    local b_mode="" b_fwd="" b_addr="" b_tun=""
    if [ "$PE_ROLE" = entry ]; then
        b_mode=$(keep_value "$PE_BASE" MODE)
        b_fwd=$(keep_value "$PE_BASE" SSH_FWD_PORT)
        b_addr=$(keep_value "$PE_BASE" TUN_ADDR)
        b_tun=$(keep_value "$PE_BASE" TUN)
    fi
    TUN=${TUN:-${b_tun:-gre1}}
    if [ -z "${TUN_NET:-}" ] && [ -n "$b_addr" ]; then TUN_NET=$(net_of "$b_addr" || true); fi
    TUN_NET=${TUN_NET:-10.99.0.0/30}
    MODE=${MODE:-$b_mode}
    read -r T_IP1 T_IP2 <<<"$(tun_pair "$TUN_NET")"
    addrs_have "$PE_ADDRS" "$TUN" "$T_IP1" "$T_IP2" && die "адрес $T_IP1 или $T_IP2 уже занят на RU, выберите другой --tun-net"
    addrs_have "$PV_ADDRS" "$TUN" "$T_IP1" "$T_IP2" && die "адрес $T_IP1 или $T_IP2 уже занят на сервере AmneziaVPN, выберите другой --tun-net"
    [ -n "${PV_CONTAINERS// /}" ] || warn "на $VPN_IP не найдено контейнеров AmneziaVPN — сначала установите протокол через приложение"
    if [ -z "${PORTS:-}" ] && [ -n "${PV_PORTS// /}" ]; then say "найдены порты AmneziaVPN: $PV_PORTS"; fi
    ask PORTS "порты AmneziaVPN для проброса (через пробел, например udp:48083 tcp:443)" "${PV_PORTS% }"
    PORTS=$(normalize_ports "$PORTS")
    ask SSH_FWD_PORT "порт на RU для SSH сервера AmneziaVPN (для приложения, 0 = не нужен)" "${b_fwd:-2222}"
    [ "$SSH_FWD_PORT" = 0 ] || need_port "$SSH_FWD_PORT"
    MODE=${MODE:-gre}
    [ "$MODE" = gre ] || [ "$MODE" = direct ] || die "--mode: gre или direct"
    if [ "$MODE" = gre ] && { [ "$PE_GRE" != yes ] || [ "$PV_GRE" != yes ]; }; then
        warn "на одном из серверов нет модуля ip_gre, будет режим direct (простой DNAT без туннеля)"
        MODE=direct
    fi
    T_MTU=$(min_mtu "$PE_MTU" "$PV_MTU")
    local p proto port busy=()
    FWD=""
    for p in $PORTS; do
        IFS=: read -r proto port <<<"$p"
        grep -qxF "$proto:$port" <<<"${PE_LISTEN// /$'\n'}" && busy+=("$proto:$port")
        FWD+="$proto:$port:$port "
    done
    if [ "$SSH_FWD_PORT" != 0 ]; then
        grep -qxF "tcp:$SSH_FWD_PORT" <<<"${PE_LISTEN// /$'\n'}" && busy+=("tcp:$SSH_FWD_PORT")
        FWD+="tcp:$SSH_FWD_PORT:$VPN_SSH_PORT"
    fi
    FWD=${FWD% }
    if [ ${#busy[@]} -gt 0 ]; then
        [ "$FORCE" = 1 ] || die "эти порты уже слушает RU-сервер: ${busy[*]} — проброс перехватил бы их. Освободите или запустите с --force"
        warn "порты ${busy[*]} заняты на RU, но --force: входящие на них уйдут на сервер AmneziaVPN"
    fi
}

conf_entry() {
    cat <<EOF
ROLE=entry
# gre = через туннель, direct = простой DNAT на адрес сервера по интернету
MODE=$MODE
TUN=$TUN
WAN=$PE_DEV
LOCAL=$PE_SRC
PUBLIC=$ENTRY_PUBLIC
REMOTE=$VPN_IP
TUN_ADDR=$T_IP1/30
PEER_TUN=$T_IP2
MTU=$T_MTU
# протокол:порт на RU:порт на сервере
FWD="$FWD"
PEER_USER=$VPN_USER
PEER_SSH_PORT=$VPN_SSH_PORT
SSH_FWD_PORT=$SSH_FWD_PORT
EOF
}

# BLOCK_RU_OPT: 1/0 из флагов или пусто — тогда как в текущем конфиге сервера AmneziaVPN
plan_block_ru() {
    B_RU=${BLOCK_RU_OPT:-$(keep_value "$PV_BASE" BLOCK_RU)}
    B_RU=${B_RU:-0}
    if [ "$B_RU" = 1 ] && [ -z "$PV_CNET" ]; then
        die "блок российских сетей требует сеть контейнеров AmneziaVPN (amn0), а её на сервере нет"
    fi
}

# после установки: первый раз заполнить список российских сетей
ru_first_fill() {
    [ "$B_RU" = 1 ] || return 0
    say "обновляю список российских сетей на сервере AmneziaVPN"
    gr_on "$1" ru-update || warn "список не обновился; блок работает по прежнему списку (если он был). Повторите: gre-relay ru-update"
}

conf_vpn_base() {
    printf 'ROLE=vpn\nTUN=%s\nLOCAL=%s\nREMOTE=%s\nTUN_ADDR=%s/30\nMTU=%s\nBLOCK_RU=%s\nVPN_PORTS="%s"\n' \
        "$TUN" "$PV_SRC" "$ENTRY_PUBLIC" "$T_IP2" "$T_MTU" "$B_RU" "$PORTS"
}

# вход: PV_*, PX_*, EXIT_IP, VPN_SEEN (адрес VPN для EXIT), EXIT_SSH_PORT EXIT_USER, ETUN_NET
plan_egress() {
    [ -n "$PV_CNET" ] || die "на сервере AmneziaVPN нет сети amn0 (контейнеров AmneziaVPN) — точка выхода не нужна или ставится вручную"
    [ "$PX_GRE" = yes ] || die "на $EXIT_IP нет модуля ip_gre"
    [ "$PV_GRE" = yes ] || die "на сервере AmneziaVPN нет модуля ip_gre"
    [ -z "${PX_CONTAINERS// /}" ] || warn "на $EXIT_IP есть контейнеры AmneziaVPN ($PX_CONTAINERS) — точно это точка выхода?"
    ETUN=gre2
    local b_addr
    b_addr=$(keep_value "$PV_KEEP" EGRESS_ADDR)
    if [ -z "${ETUN_NET:-}" ] && [ -n "$b_addr" ]; then ETUN_NET=$(net_of "$b_addr" || true); fi
    ETUN_NET=${ETUN_NET:-10.99.1.0/30}
    read -r X_IP1 X_IP2 <<<"$(tun_pair "$ETUN_NET")"
    addrs_have "$PV_ADDRS" "$ETUN" "$X_IP1" "$X_IP2" && die "адрес $X_IP1 или $X_IP2 уже занят на сервере AmneziaVPN, выберите другой --egress-tun-net"
    addrs_have "$PX_ADDRS" gre1 "$X_IP1" "$X_IP2" && die "адрес $X_IP1 или $X_IP2 уже занят на $EXIT_IP, выберите другой --egress-tun-net"
    X_MTU=$(min_mtu "$PV_MTU" "$PX_MTU")
    X_CONTAINER=$(awk '{print $1}' <<<"$PV_CONTAINERS")
}

conf_egress() {
    printf 'ROLE=egress\nTUN=gre1\nWAN=%s\nLOCAL=%s\nREMOTE=%s\nTUN_ADDR=%s/30\nPEER_TUN=%s\nMTU=%s\n' \
        "$PX_DEV" "$PX_SRC" "$VPN_SEEN" "$X_IP2" "$X_IP1" "$X_MTU"
}

conf_vpn_egress() {
    cat <<EOF
WAN=$PV_DEV
CLIENT_IF=amn0
CLIENT_NET=$PV_CNET
CHECK_CONTAINER=$X_CONTAINER
EGRESS=$EXIT_IP
EGRESS_TUN=$ETUN
EGRESS_ADDR=$X_IP1/30
EGRESS_PEER=$X_IP2
EGRESS_MTU=$X_MTU
EGRESS_SSH_PORT=$EXIT_SSH_PORT
EGRESS_USER=$EXIT_USER
EOF
}

# RU-выход — тот же сервер роли egress, но на российском VPS; к нему идут только российские сети клиентов.
# вход: PV_*, PR_*, RUX_IP, VPN_IP, RUX_SSH_PORT RUX_USER, RTUN_NET
plan_ruexit() {
    [ -n "$PV_CNET" ] || die "на сервере AmneziaVPN нет сети amn0 (контейнеров AmneziaVPN) — RU-выход не нужен"
    [ "$PR_GRE" = yes ] || die "на $RUX_IP нет модуля ip_gre"
    [ "$PV_GRE" = yes ] || die "на сервере AmneziaVPN нет модуля ip_gre"
    [ -z "${PR_CONTAINERS// /}" ] || warn "на $RUX_IP есть контейнеры AmneziaVPN ($PR_CONTAINERS) — точно это RU-выход?"
    RTUN=gre3
    local b_addr
    b_addr=$(keep_value "$PV_RUKEEP" RUEXIT_ADDR)
    if [ -z "${RTUN_NET:-}" ] && [ -n "$b_addr" ]; then RTUN_NET=$(net_of "$b_addr" || true); fi
    RTUN_NET=${RTUN_NET:-10.99.2.0/30}
    read -r R_IP1 R_IP2 <<<"$(tun_pair "$RTUN_NET")"
    addrs_have "$PV_ADDRS" "$RTUN" "$R_IP1" "$R_IP2" && die "адрес $R_IP1 или $R_IP2 уже занят на сервере AmneziaVPN, выберите другой --ru-tun-net"
    addrs_have "$PR_ADDRS" gre1 "$R_IP1" "$R_IP2" && die "адрес $R_IP1 или $R_IP2 уже занят на $RUX_IP, выберите другой --ru-tun-net"
    R_MTU=$(min_mtu "$PV_MTU" "$PR_MTU")
}

conf_ruexit() {
    printf 'ROLE=egress\nTUN=gre1\nWAN=%s\nLOCAL=%s\nREMOTE=%s\nTUN_ADDR=%s/30\nPEER_TUN=%s\nMTU=%s\n' \
        "$PR_DEV" "$PR_SRC" "$VPN_SEEN" "$R_IP2" "$R_IP1" "$R_MTU"
}

conf_vpn_ruexit() {
    cat <<EOF
RUEXIT=$RUX_IP
RUEXIT_TUN=$RTUN
RUEXIT_ADDR=$R_IP1/30
RUEXIT_PEER=$R_IP2
RUEXIT_MTU=$R_MTU
RUEXIT_SSH_PORT=$RUX_SSH_PORT
RUEXIT_USER=$RUX_USER
EOF
}

keep_value() { sed -n "s/^$2=//p" <<<"$1" | head -1; }

# после установки: проверить вход и при необходимости перейти в direct
verify_entry() {
    local st
    st=$(gr_on "$1" status 2>&1 || true)
    if grep -q "связь: SSH сервера" <<<"$st" && ! grep -q "НЕ отвечает" <<<"$st"; then
        say "RU: $(grep 'связь:' <<<"$st")"
        return 0
    fi
    warn "RU: $(grep 'связь:' <<<"$st" || echo 'нет ответа')"
    [ "$MODE" = gre ] || return 0
    # SSH сервера мог просто временно отказать (защита от перебора), поэтому без вопроса режим не меняем
    if [ "$ASSUME_YES" = 1 ] || ! have_tty; then
        warn "если GRE действительно режут, переключите вход: gre-relay mode direct (на RU)"
    elif confirm "Через GRE сервер не отвечает (кто-то режет протокол 47?). Перейти в режим direct?"; then
        gr_on "$1" mode direct | grep 'связь:' || true
    fi
}

verify_vpn() {
    local st
    st=$(gr_on "$1" status 2>&1 || true)
    grep -E 'точка выхода|связь с точкой|правила маршрутизации|видно с адреса|RU-выход|связь с RU' <<<"$st" | sed 's/^/    /' || true
    if grep -q 'правила маршрутизации: НЕТ' <<<"$st"; then warn "на сервере AmneziaVPN нет правил маршрутизации: клиенты без интернета"; fi
    # $2 — допустимые адреса через |, например "внешний IP|адрес за NAT"
    if [ -n "${2:-}" ] && ! grep -qE "видно с адреса: ($2)$" <<<"$st"; then
        warn "клиенты видны не с адреса точки выхода (${2//|/ или }) — проверьте: gre-relay status на сервере AmneziaVPN"
    fi
}

# старый EXIT больше не нужен: попробовать снять с него сервис
retire_exit() {
    local ip=$1 port=$2 user=$3 sudo=""
    [ "$user" = root ] || sudo="sudo"
    say "снимаю сервис со старой точки выхода $ip"
    # shellcheck disable=SC2086
    ssh -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new ${GRE_RELAY_SSH_OPTS:-} -p "$port" "$user@$ip" \
        "$sudo $SELF uninstall --local-only --yes" >/dev/null 2>&1 \
        || warn "на $ip сервис снять не удалось (нет доступа?); выполните там: gre-relay uninstall"
}

print_app_help() {
    echo "Клиентам: в конфигах AmneziaVPN адрес сервера — $ENTRY_PUBLIC (порты те же)."
    [ "$SSH_FWD_PORT" != 0 ] || return 0
    cat <<EOF
Чтобы AmneziaVPN само писало этот адрес в новые подключения, добавьте в приложении
сервер заново: адрес $ENTRY_PUBLIC, порт $SSH_FWD_PORT, пользователь $VPN_USER и тот же ключ
или пароль, что для $VPN_IP. Приложение найдёт уже установленные протоколы.
Старую запись удаляйте только «из приложения» — не «очистить сервер».
EOF
}

cmd_deploy() {
    local ENTRY_IP="" VPN_IP="" EXIT_IP="" NO_EXIT=0 USER_ALL=root KEYS_ONLY=0 RUX_IP="" NO_RUX=0
    local ENTRY_SSH_PORT=22 VPN_SSH_PORT=22 EXIT_SSH_PORT=22 RUX_SSH_PORT=22
    PORTS="" SSH_FWD_PORT="" MODE="" TUN_NET="" ETUN_NET="" RTUN_NET="" TUN="" BLOCK_RU_OPT=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --ru-exit) RUX_IP=$2; shift 2 ;;
            --no-ru-exit) NO_RUX=1; shift ;;
            --ru-exit-ssh-port) RUX_SSH_PORT=$2; shift 2 ;;
            --ru-tun-net) RTUN_NET=$2; shift 2 ;;
            --block-ru) BLOCK_RU_OPT=1; shift ;;
            --no-block-ru) BLOCK_RU_OPT=0; shift ;;
            --ssh-keys-only) KEYS_ONLY=1; shift ;;
            --entry) ENTRY_IP=$2; shift 2 ;;
            --vpn) VPN_IP=$2; shift 2 ;;
            --exit) EXIT_IP=$2; shift 2 ;;
            --no-exit) NO_EXIT=1; shift ;;
            --user) USER_ALL=$2; shift 2 ;;
            --entry-ssh-port) ENTRY_SSH_PORT=$2; shift 2 ;;
            --vpn-ssh-port) VPN_SSH_PORT=$2; shift 2 ;;
            --exit-ssh-port) EXIT_SSH_PORT=$2; shift 2 ;;
            --ports) PORTS=$2; shift 2 ;;
            --ssh-fwd-port) SSH_FWD_PORT=$2; shift 2 ;;
            --mode) MODE=$2; shift 2 ;;
            --tun-net) TUN_NET=$2; shift 2 ;;
            --egress-tun-net) ETUN_NET=$2; shift 2 ;;
            --force) FORCE=1; shift ;;
            --yes|-y) ASSUME_YES=1; shift ;;
            *) die "неизвестный параметр: $1" ;;
        esac
    done
    command -v ssh >/dev/null || die "нужен ssh"
    command -v base64 >/dev/null || die "нужен base64"
    local src_file
    src_file=$(self_file)

    ask ENTRY_IP "IP RU-сервера (вход)"
    need_ipv4 "$ENTRY_IP"
    ask VPN_IP "IP сервера AmneziaVPN"
    need_ipv4 "$VPN_IP"
    if [ "$NO_EXIT" = 0 ] && [ -z "$EXIT_IP" ] && [ "$ASSUME_YES" = 0 ]; then
        ask EXIT_IP "IP точки выхода (Enter — оставить как есть или без неё)" ""
    fi
    [ -z "$EXIT_IP" ] || need_ipv4 "$EXIT_IP"
    [ -z "$EXIT_IP" ] || [ "$NO_EXIT" = 0 ] || die "--exit и --no-exit вместе не имеют смысла"
    need_port "$ENTRY_SSH_PORT"; need_port "$VPN_SSH_PORT"; need_port "$EXIT_SSH_PORT"; need_port "$RUX_SSH_PORT"
    [ "$ENTRY_IP" != "$VPN_IP" ] && [ "$EXIT_IP" != "$VPN_IP" ] && [ "$EXIT_IP" != "$ENTRY_IP" ] || die "адреса серверов должны различаться"
    [ -z "$RUX_IP" ] || need_ipv4 "$RUX_IP"
    [ -z "$RUX_IP" ] || [ "$NO_RUX" = 0 ] || die "--ru-exit и --no-ru-exit вместе не имеют смысла"
    if [ -n "$RUX_IP" ]; then
        # RU-выход отдельно от входа: если его адрес «засветят» и заблокируют, вход у клиентов останется
        for ip in "$ENTRY_IP" "$VPN_IP" "$EXIT_IP"; do [ "$RUX_IP" != "$ip" ] || die "RU-выход должен быть отдельным сервером"; done
    fi
    [ -z "$EXIT_IP" ] || [ "$EXIT_IP" != "$RUX_IP" ] || die "точка выхода и RU-выход должны быть разными серверами"
    local VPN_USER=$USER_ALL EXIT_USER=$USER_ALL RUX_USER=$USER_ALL ip
    ENTRY_PUBLIC=$ENTRY_IP
    VPN_SEEN=$VPN_IP

    ssh_connect entry "$ENTRY_IP" "$ENTRY_SSH_PORT" "$USER_ALL"
    ssh_connect vpn "$VPN_IP" "$VPN_SSH_PORT" "$USER_ALL"
    probe entry PE
    probe vpn PV
    say "RU: $PE_SRC на $PE_DEV   сервер AmneziaVPN: $PV_SRC на $PV_DEV, контейнеры: ${PV_CONTAINERS:-нет}"

    local OLD_EXIT OLD_EXIT_PORT OLD_EXIT_USER EGRESS_ACTION=none
    OLD_EXIT=$(keep_value "$PV_KEEP" EGRESS)
    OLD_EXIT_PORT=$(keep_value "$PV_KEEP" EGRESS_SSH_PORT)
    OLD_EXIT_USER=$(keep_value "$PV_KEEP" EGRESS_USER)
    if [ -n "$EXIT_IP" ]; then
        EGRESS_ACTION="set"
        ssh_connect exit "$EXIT_IP" "$EXIT_SSH_PORT" "$EXIT_USER"
        probe exit PX
        say "точка выхода: $PX_SRC на $PX_DEV"
    elif [ "$NO_EXIT" = 1 ]; then
        [ -n "$OLD_EXIT" ] && EGRESS_ACTION=remove
    elif [ -n "$OLD_EXIT" ]; then
        EGRESS_ACTION=keep
    fi

    local OLD_RUX OLD_RUX_PORT OLD_RUX_USER RU_ACTION=none
    OLD_RUX=$(keep_value "$PV_RUKEEP" RUEXIT)
    OLD_RUX_PORT=$(keep_value "$PV_RUKEEP" RUEXIT_SSH_PORT)
    OLD_RUX_USER=$(keep_value "$PV_RUKEEP" RUEXIT_USER)
    if [ -n "$RUX_IP" ] && [ "$RUX_IP" = "$OLD_EXIT" ]; then die "$RUX_IP сейчас точка выхода — RU-выходом он быть не может"; fi
    if [ -n "$EXIT_IP" ] && [ "$EXIT_IP" = "$OLD_RUX" ]; then die "$EXIT_IP сейчас RU-выход — точкой выхода он быть не может"; fi
    if [ -n "$RUX_IP" ]; then
        RU_ACTION="set"
        ssh_connect rux "$RUX_IP" "$RUX_SSH_PORT" "$RUX_USER"
        probe rux PR
        say "RU-выход: $PR_SRC на $PR_DEV"
    elif [ "$NO_RUX" = 1 ]; then
        [ -n "$OLD_RUX" ] && RU_ACTION=remove
    elif [ -n "$OLD_RUX" ]; then
        RU_ACTION=keep
    fi

    plan_entry
    plan_block_ru
    if [ "$RU_ACTION" = set ] || [ "$RU_ACTION" = keep ]; then
        [ "${BLOCK_RU_OPT:-}" != 0 ] || die "RU-выход работает на списке российских сетей: --no-block-ru вместе с ним нельзя (выключите его: --no-ru-exit)"
        B_RU=1
    fi
    [ "$EGRESS_ACTION" = set ] && plan_egress
    [ "$RU_ACTION" = set ] && plan_ruexit

    cat <<EOF

Будет настроено:
  RU-вход:          $ENTRY_IP ($PE_SRC на $PE_DEV), туннель $TUN $T_IP1/30, режим $MODE, MTU $T_MTU
                    проброс: $FWD  (протокол:порт на RU:порт на сервере)
  сервер AmneziaVPN: $VPN_IP ($PV_SRC на $PV_DEV), туннель $TUN $T_IP2/30
                    блок российских сетей для клиентов: $([ "$B_RU" = 1 ] && echo вкл || echo выкл)
EOF
    case "$EGRESS_ACTION" in
        set) echo "  точка выхода:     $EXIT_IP, туннель $ETUN $X_IP1/30 <-> gre1 $X_IP2/30, MTU $X_MTU; клиенты из $PV_CNET выходят с её адреса, kill switch" ;;
        keep) echo "  точка выхода:     остаётся $OLD_EXIT" ;;
        remove) echo "  точка выхода:     $OLD_EXIT ОТКЛЮЧАЕТСЯ, клиенты будут выходить с адреса $VPN_IP" ;;
        none) echo "  точка выхода:     нет, клиенты выходят в интернет с адреса $VPN_IP" ;;
    esac
    if [ "$EGRESS_ACTION" = set ] && [ -n "$OLD_EXIT" ] && [ "$OLD_EXIT" != "$EXIT_IP" ]; then
        echo "  старая точка выхода $OLD_EXIT отключается"
    fi
    case "$RU_ACTION" in
        set) echo "  RU-выход:         $RUX_IP, туннель $RTUN $R_IP1/30 <-> gre1 $R_IP2/30, MTU $R_MTU; российские сети клиентов выходят с его адреса" ;;
        keep) echo "  RU-выход:         остаётся $OLD_RUX" ;;
        remove) echo "  RU-выход:         $OLD_RUX ОТКЛЮЧАЕТСЯ, российские сети клиентам будут $([ "$B_RU" = 1 ] && echo закрыты || echo открыты через точку выхода)" ;;
    esac
    if [ "$RU_ACTION" = set ] && [ -n "$OLD_RUX" ] && [ "$OLD_RUX" != "$RUX_IP" ]; then
        echo "  старый RU-выход $OLD_RUX отключается"
    fi
    if [ "$KEYS_ONLY" = 1 ]; then
        echo "  SSH на серверах:  только по ключу, пароли выключаются (приложение AmneziaVPN должно входить по ключу)"
    fi
    echo "  клиенты VPN могут потерять связь на несколько секунд"
    confirm "Продолжить?" || die "отменено"

    if [ "$EGRESS_ACTION" = set ]; then
        say "ставлю точку выхода $EXIT_IP"
        conf_egress | deploy_to exit "$src_file"
    fi
    if [ "$RU_ACTION" = set ]; then
        say "ставлю RU-выход $RUX_IP"
        conf_ruexit | deploy_to rux "$src_file"
    fi
    say "ставлю сервер AmneziaVPN $VPN_IP"
    {
        conf_vpn_base
        case "$EGRESS_ACTION" in
            set) conf_vpn_egress ;;
            keep) printf '%s\n' "$PV_KEEP" ;;
        esac
        case "$RU_ACTION" in
            set) conf_vpn_ruexit ;;
            keep) printf '%s\n' "$PV_RUKEEP" ;;
        esac
    } | deploy_to vpn "$src_file"
    ru_first_fill vpn
    say "ставлю RU-вход $ENTRY_IP"
    conf_entry | deploy_to entry "$src_file"

    local old_etun old_rtun
    old_etun=$(keep_value "$PV_KEEP" EGRESS_TUN)
    if [ "$EGRESS_ACTION" = remove ] && [ -n "$old_etun" ]; then
        echo "ip link del $old_etun 2>/dev/null || true" | rrun vpn
    fi
    old_rtun=$(keep_value "$PV_RUKEEP" RUEXIT_TUN)
    if [ "$RU_ACTION" = remove ] && [ -n "$old_rtun" ]; then
        echo "ip link del $old_rtun 2>/dev/null || true" | rrun vpn
    fi
    verify_entry entry
    case "$EGRESS_ACTION" in
        set) verify_vpn vpn "$EXIT_IP|$PX_SRC" ;;
        keep) verify_vpn vpn "$OLD_EXIT" ;;
        *) verify_vpn vpn ;;
    esac
    if [ -n "$OLD_EXIT" ] && { [ "$EGRESS_ACTION" = remove ] || { [ "$EGRESS_ACTION" = set ] && [ "$OLD_EXIT" != "$EXIT_IP" ]; }; }; then
        retire_exit "$OLD_EXIT" "${OLD_EXIT_PORT:-22}" "${OLD_EXIT_USER:-root}"
    fi
    if [ -n "$OLD_RUX" ] && { [ "$RU_ACTION" = remove ] || { [ "$RU_ACTION" = set ] && [ "$OLD_RUX" != "$RUX_IP" ]; }; }; then
        retire_exit "$OLD_RUX" "${OLD_RUX_PORT:-22}" "${OLD_RUX_USER:-root}"
    fi
    if [ "$KEYS_ONLY" = 1 ]; then
        say "SSH только по ключу"
        if [ "$EGRESS_ACTION" = set ]; then ssh_harden_on exit; fi
        if [ "$RU_ACTION" = set ]; then ssh_harden_on rux; fi
        ssh_harden_on vpn "$T_IP1,$ENTRY_PUBLIC"
        ssh_harden_on entry
    fi
    echo
    say "готово"
    print_app_help
}

# sshd только по ключу (root тоже, но без пароля); $1 — адреса через запятую, которые не наказывать
# за неудачные входы (PerSourcePenalties): все подключения через RU-проброс приходят с одного адреса
ssh_harden_script() {
    cat <<EOF
set -e
f=/etc/ssh/sshd_config.d/00-gre-relay-hardening.conf
mkdir -p /etc/ssh/sshd_config.d /run/sshd
printf '%s\n' 'PermitRootLogin prohibit-password' 'PasswordAuthentication no' \
    'KbdInteractiveAuthentication no' 'PubkeyAuthentication yes' >\$f.new
if [ -n "$1" ] && sshd -T 2>/dev/null | grep -q '^persourcepenalties '; then
    echo 'PerSourcePenaltyExemptList $1' >>\$f.new
fi
mv \$f.new \$f
if ! sshd -t; then rm -f \$f; echo "sshd -t не прошёл, изменения отменены" >&2; exit 1; fi
systemctl try-reload-or-restart ssh.service 2>/dev/null || systemctl try-reload-or-restart sshd.service 2>/dev/null || true
sshd -T | grep -E '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|persourcepenaltyexemptlist) ' | tr '\n' ' '
echo
EOF
}

# имя подключения, исключения: включить и сразу проверить, что новый вход по ключу работает
ssh_harden_on() {
    local name=$1 dest_var="DEST_$1" port_var="PORT_$1" out
    out=$(ssh_harden_script "${2:-}" | rrun "$name") || die "не удалось включить вход только по ключу на ${!dest_var}"
    say "${!dest_var}: $out"
    # shellcheck disable=SC2086
    ssh -o ControlPath=none -o BatchMode=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=accept-new ${GRE_RELAY_SSH_OPTS:-} \
        -p "${!port_var}" "${!dest_var}" true \
        || warn "${!dest_var}: новый вход по ключу НЕ прошёл — проверьте, пока открыта текущая сессия"
}

cmd_harden_ssh() {
    local HOST="" PORT=22 USER_=root EXEMPT=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --host) HOST=$2; shift 2 ;;
            --port) PORT=$2; shift 2 ;;
            --user) USER_=$2; shift 2 ;;
            --exempt) EXEMPT=$2; shift 2 ;;
            --yes|-y) ASSUME_YES=1; shift ;;
            *) die "неизвестный параметр: $1" ;;
        esac
    done
    need_ipv4 "$HOST"
    need_port "$PORT"
    confirm "На $HOST вход по SSH будет только по ключу (пароли выключатся). Ваш ключ туда уже пускает?" || die "отменено"
    ssh_connect host "$HOST" "$PORT" "$USER_"
    ssh_harden_on host "$EXEMPT"
}

cmd_check() {
    local ENTRY_IP="" VPN_IP="" EXIT_IP="" USER_ALL=root name ip port
    local ENTRY_SSH_PORT=22 VPN_SSH_PORT=22 EXIT_SSH_PORT=22
    while [ $# -gt 0 ]; do
        case "$1" in
            --entry) ENTRY_IP=$2; shift 2 ;;
            --vpn) VPN_IP=$2; shift 2 ;;
            --exit) EXIT_IP=$2; shift 2 ;;
            --user) USER_ALL=$2; shift 2 ;;
            --entry-ssh-port) ENTRY_SSH_PORT=$2; shift 2 ;;
            --vpn-ssh-port) VPN_SSH_PORT=$2; shift 2 ;;
            --exit-ssh-port) EXIT_SSH_PORT=$2; shift 2 ;;
            *) die "неизвестный параметр: $1" ;;
        esac
    done
    [ -n "$ENTRY_IP$VPN_IP$EXIT_IP" ] || die "укажите хотя бы один из --entry, --vpn, --exit"
    for name in entry vpn exit; do
        case "$name" in
            entry) ip=$ENTRY_IP port=$ENTRY_SSH_PORT ;;
            vpn) ip=$VPN_IP port=$VPN_SSH_PORT ;;
            exit) ip=$EXIT_IP port=$EXIT_SSH_PORT ;;
        esac
        [ -n "$ip" ] || continue
        echo "######## $name: $ip"
        # shellcheck disable=SC2086
        ssh -o ConnectTimeout=20 -o StrictHostKeyChecking=accept-new ${GRE_RELAY_SSH_OPTS:-} -p "$port" "$USER_ALL@$ip" \
            "$([ "$USER_ALL" = root ] || echo sudo) $SELF status" || warn "$ip: не удалось получить состояние"
    done
}

cmd_install() {
    local VPN_SSH_PORT="" VPN_USER=""
    VPN_IP="" PORTS="" SSH_FWD_PORT="" TUN_NET="" TUN="" MODE="" BLOCK_RU_OPT=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --block-ru) BLOCK_RU_OPT=1; shift ;;
            --no-block-ru) BLOCK_RU_OPT=0; shift ;;
            --peer) VPN_IP=$2; shift 2 ;;
            --peer-ssh-port) VPN_SSH_PORT=$2; shift 2 ;;
            --peer-user) VPN_USER=$2; shift 2 ;;
            --ports) PORTS=$2; shift 2 ;;
            --ssh-fwd-port) SSH_FWD_PORT=$2; shift 2 ;;
            --tun-net) TUN_NET=$2; shift 2 ;;
            --tun) TUN=$2; shift 2 ;;
            --mode) MODE=$2; shift 2 ;;
            --force) FORCE=1; shift ;;
            --yes|-y) ASSUME_YES=1; shift ;;
            *) die "неизвестный параметр: $1" ;;
        esac
    done
    [ "$(id -u)" = 0 ] || die "запустите от root"
    command -v systemctl >/dev/null || die "нужен systemd"
    local src_file
    src_file=$(self_file)

    probe local PE
    say "этот (RU) сервер: интерфейс $PE_DEV, адрес $PE_SRC"
    ask VPN_IP "IP сервера AmneziaVPN"
    need_ipv4 "$VPN_IP"
    [ "$VPN_IP" != "$PE_SRC" ] || die "это адрес этого же сервера"
    ask VPN_SSH_PORT "его SSH-порт" 22
    need_port "$VPN_SSH_PORT"
    ask VPN_USER "пользователь SSH на нём" root

    ssh_connect vpn "$VPN_IP" "$VPN_SSH_PORT" "$VPN_USER"
    ENTRY_PUBLIC=$(seen_from vpn)
    say "снаружи этот сервер виден как $ENTRY_PUBLIC"
    probe vpn PV
    say "сервер AmneziaVPN: $PV_SRC на $PV_DEV, контейнеры: ${PV_CONTAINERS:-нет}"
    plan_entry
    plan_block_ru
    if [ -n "$PV_RUKEEP" ]; then
        [ "${BLOCK_RU_OPT:-}" != 0 ] || die "на сервере AmneziaVPN настроен RU-выход, ему нужен список российских сетей: --no-block-ru нельзя"
        B_RU=1
    fi

    cat <<EOF

Будет настроено:
  RU (этот):         $PE_SRC на $PE_DEV, снаружи $ENTRY_PUBLIC, туннель $TUN $T_IP1/30
  сервер AmneziaVPN: $VPN_IP ($PV_SRC на $PV_DEV), туннель $TUN $T_IP2/30
  режим:             $MODE, MTU туннеля $T_MTU
  проброс:           $FWD  (протокол:порт на RU:порт на сервере)
  блок российских сетей для клиентов: $([ "$B_RU" = 1 ] && echo вкл || echo выкл)
EOF
    if [ -n "$PV_KEEP" ]; then echo "  точка выхода на сервере AmneziaVPN сохраняется"; fi
    if [ -n "$PV_RUKEEP" ]; then echo "  RU-выход на сервере AmneziaVPN сохраняется"; fi
    confirm "Продолжить?" || die "отменено"

    say "ставлю на $VPN_IP"
    {
        conf_vpn_base
        if [ -n "$PV_KEEP" ]; then printf '%s\n' "$PV_KEEP"; fi
        if [ -n "$PV_RUKEEP" ]; then printf '%s\n' "$PV_RUKEEP"; fi
    } | deploy_to vpn "$src_file"
    ru_first_fill vpn
    say "ставлю здесь"
    conf_entry | deploy_to local "$src_file"
    verify_entry local
    echo
    say "готово"
    print_app_help
    if [ -z "$PV_KEEP" ]; then echo "Точка выхода: на $VPN_IP выполните gre-relay egress-install"; fi
}

cmd_egress_install() {
    EXIT_IP="" ETUN_NET=""
    local EXIT_SSH_PORT="" EXIT_USER=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --egress) EXIT_IP=$2; shift 2 ;;
            --egress-ssh-port) EXIT_SSH_PORT=$2; shift 2 ;;
            --egress-user) EXIT_USER=$2; shift 2 ;;
            --tun-net) ETUN_NET=$2; shift 2 ;;
            --yes|-y) ASSUME_YES=1; shift ;;
            *) die "неизвестный параметр: $1" ;;
        esac
    done
    [ "$(id -u)" = 0 ] || die "запустите от root"
    load_conf
    [ "$ROLE" = vpn ] || die "egress-install запускается на сервере AmneziaVPN (сначала настройте вход)"
    local src_file OLD_EXIT=$EGRESS OLD_PORT=${EGRESS_SSH_PORT:-22} OLD_USER=${EGRESS_USER:-root}
    src_file=$(self_file)

    probe local PV
    [ -n "$PV_CNET" ] || die "нет сети amn0 (контейнеров AmneziaVPN)"
    ask EXIT_IP "IP точки выхода"
    need_ipv4 "$EXIT_IP"
    [ "$EXIT_IP" != "$PV_SRC" ] && [ "$EXIT_IP" != "$REMOTE" ] || die "это адрес одного из серверов связки"
    ask EXIT_SSH_PORT "её SSH-порт" 22
    need_port "$EXIT_SSH_PORT"
    ask EXIT_USER "пользователь SSH на ней" root

    ssh_connect exit "$EXIT_IP" "$EXIT_SSH_PORT" "$EXIT_USER"
    VPN_SEEN=$(seen_from exit)
    probe exit PX
    plan_egress
    say "точка выхода: $PX_SRC на $PX_DEV, этот сервер виден ей как $VPN_SEEN"

    cat <<EOF

Будет настроено:
  этот сервер:   туннель $ETUN $X_IP1/30 до $EXIT_IP, MTU $X_MTU
                 трафик клиентов из $PV_CNET уходит в интернет через $EXIT_IP
                 kill switch: если туннель не работает, клиенты остаются без интернета
  точка выхода:  $EXIT_IP, туннель gre1 $X_IP2/30, NAT наружу с адреса $PX_SRC
EOF
    [ -z "$OLD_EXIT" ] || [ "$OLD_EXIT" = "$EXIT_IP" ] || echo "  прежняя точка выхода $OLD_EXIT отключается"
    echo "  клиенты VPN потеряют связь на несколько секунд"
    confirm "Продолжить?" || die "отменено"

    say "ставлю на $EXIT_IP"
    conf_egress | deploy_to exit "$src_file"
    say "переключаю клиентов на точку выхода"
    local base
    base=$(sed '/^$/d' "$CONF" | grep -vE "^($EGRESS_KEYS)=" || true)
    { printf '%s\n' "$base"; conf_vpn_egress; } | deploy_to local "$src_file"
    verify_vpn local "$EXIT_IP|$PX_SRC"
    if [ -n "$OLD_EXIT" ] && [ "$OLD_EXIT" != "$EXIT_IP" ]; then retire_exit "$OLD_EXIT" "$OLD_PORT" "$OLD_USER"; fi
    say "готово. Проверка: gre-relay status"
}

cmd_egress_remove() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --local-only) LOCAL_ONLY=1; shift ;;
            --yes|-y) ASSUME_YES=1; shift ;;
            *) die "неизвестный параметр: $1" ;;
        esac
    done
    [ "$(id -u)" = 0 ] || die "запустите от root"
    load_conf
    [ "$ROLE" = vpn ] || die "egress-remove запускается на сервере AmneziaVPN"
    [ -n "$EGRESS" ] || die "точка выхода не настроена"
    confirm "Клиенты снова будут выходить в интернет с адреса этого сервера ($LOCAL). Продолжить?" || die "отменено"
    local egr=$EGRESS port=${EGRESS_SSH_PORT:-22} user=${EGRESS_USER:-root} etun=$EGRESS_TUN
    sed '/^$/d' "$CONF" | grep -vE "^($EGRESS_KEYS)=" >"$CONF.new" || true
    mv "$CONF.new" "$CONF"
    systemctl reload-or-restart gre-relay || die "сервис не запустился: systemctl status gre-relay"
    ip link del "$etun" 2>/dev/null || true
    say "точка выхода отключена"
    [ "$LOCAL_ONLY" = 1 ] || retire_exit "$egr" "$port" "$user"
}

cmd_uninstall() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --local-only) LOCAL_ONLY=1; shift ;;
            --yes|-y) ASSUME_YES=1; shift ;;
            *) die "неизвестный параметр: $1" ;;
        esac
    done
    [ "$(id -u)" = 0 ] || die "запустите от root"
    load_conf
    if [ "$ROLE" = entry ] && [ "$LOCAL_ONLY" = 0 ]; then
        confirm "Удалить gre-relay здесь и на $REMOTE?" || die "отменено"
        local sudo=""
        [ "${PEER_USER:-root}" = root ] || sudo="sudo"
        ssh -o ConnectTimeout=20 -p "${PEER_SSH_PORT:-22}" "${PEER_USER:-root}@$REMOTE" "$sudo $SELF uninstall --local-only --yes" \
            || warn "на $REMOTE удалить не удалось, выполните там: gre-relay uninstall --local-only"
    else
        confirm "Удалить gre-relay на этом сервере?" || die "отменено"
    fi
    if [ "$ROLE" = vpn ] && [ -n "$EGRESS" ]; then warn "точка выхода $EGRESS отключена; сервис на ней удалите там: gre-relay uninstall"; fi
    if [ "$ROLE" = vpn ] && [ -n "$RUEXIT" ]; then warn "RU-выход $RUEXIT отключён; сервис на нём удалите там: gre-relay uninstall"; fi
    systemctl disable --now gre-relay >/dev/null 2>&1 || true
    systemctl disable --now gre-relay-ru.timer >/dev/null 2>&1 || true
    cmd_down full 2>/dev/null || true
    ipset destroy "$RU_SET" 2>/dev/null || true
    ipset destroy "${RU_SET}_new" 2>/dev/null || true
    # сохранённые наборы ipset-persistent (их пишет, например, rkn-guard) вернули бы набор после перезагрузки
    if [ -f /etc/iptables/ipsets ] && grep -q "$RU_SET" /etc/iptables/ipsets; then
        sed -i "/ $RU_SET\( \|_new \|\$\)/d" /etc/iptables/ipsets
    fi
    rm -f "$UNIT" "$CONF" "$SYSCTL_FILE" "$DROPIN" "$NETWORKD_DROPIN" "$RU_SVC" "$RU_TIMER" "$RU_STATE"
    rmdir "$DROPIN_DIR" "$NETWORKD_DIR" "$(dirname "$RU_STATE")" 2>/dev/null || true
    # иначе правила, попавшие в сохранённый набор (netfilter-persistent), вернутся после перезагрузки
    if [ -f /etc/iptables/rules.v4 ] && grep -q GRE_RELAY /etc/iptables/rules.v4; then
        sed -i '/GRE_RELAY/d' /etc/iptables/rules.v4
    fi
    systemctl daemon-reload
    rm -f "$SELF"
    say "gre-relay удалён (net.ipv4.ip_forward остаётся как есть до перезагрузки)"
}

main() {
    local cmd=${1:-help}
    [ $# -gt 0 ] && shift
    if [ "${BASH_VERSINFO[0]}" -lt 4 ] || { [ "${BASH_VERSINFO[0]}" = 4 ] && [ "${BASH_VERSINFO[1]}" -lt 3 ]; }; then
        die "нужен bash 4.3 или новее (сейчас $BASH_VERSION); на macOS: brew install bash"
    fi
    case "$cmd" in
        guard) cmd_guard ;;
        ru-update) cmd_ru_update "$@" ;;
        deploy) cmd_deploy "$@" ;;
        check) cmd_check "$@" ;;
        harden-ssh) cmd_harden_ssh "$@" ;;
        install) cmd_install "$@" ;;
        egress-install) cmd_egress_install "$@" ;;
        egress-remove) cmd_egress_remove "$@" ;;
        up) cmd_up ;;
        down) cmd_down ;;
        status) cmd_status ;;
        mode) cmd_mode "$@" ;;
        uninstall) cmd_uninstall "$@" ;;
        help | -h | --help) usage ;;
        *)
            usage
            exit 1
            ;;
    esac
}

main "$@"
