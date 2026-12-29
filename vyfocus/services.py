"""Is every service that the config asks for working? Compares the config with what the exporter says"""
import fnmatch
import re
import time

DAY = 86400
SHORT = 14 * DAY  # certbot renews 30 days before the end
OLD = 30 * DAY    # rules of Suricata change daily
RECENT = 5 * 60   # WireGuard shakes hands every 2 minutes while there is traffic

# (name, page, paths in the config, units). A * in a path is any name
SERVICES = [
    ('DNS forwarding', 'dns', ['service dns forwarding'], ['pdns-recursor*']),
    ('Dynamic DNS', 'dns', ['service dns dynamic'], ['ddclient*']),
    ('Time (NTP)', 'dns', ['service ntp'], ['chrony*']),
    ('DHCP server', 'dhcp', ['service dhcp-server'], ['isc-kea-dhcp4-server*']),
    ('DHCPv6 server', 'dhcp', ['service dhcpv6-server'], ['isc-kea-dhcp6-server*']),
    ('DHCP relay', 'services', ['service dhcp-relay'], ['isc-dhcp-relay.service']),
    ('DHCPv6 relay', 'services', ['service dhcpv6-relay'], ['isc-dhcp-relay6*']),
    ('Router advertisements', 'services', ['service router-advert'], ['radvd*']),
    ('SSH', 'system', ['service ssh'], ['ssh.service', 'ssh@*']),
    ('Web interface (API)', 'services', ['service https'], ['nginx.service']),
    ('WireGuard', 'vpn', ['interfaces wireguard'], []),
    ('IPsec', 'vpn', ['vpn ipsec'], ['strongswan.service']),
    ('OpenVPN', 'vpn', ['interfaces openvpn'], ['openvpn@*']),
    ('OpenConnect', 'vpn', ['vpn openconnect'], ['ocserv.service']),
    ('L2TP', 'vpn', ['vpn l2tp'], ['accel-ppp@l2tp.service']),
    ('SSTP', 'vpn', ['vpn sstp'], ['accel-ppp@sstp.service']),
    ('PPTP', 'vpn', ['vpn pptp'], ['accel-ppp@pptp.service']),
    ('PPPoE server', 'services', ['service pppoe-server'], ['accel-ppp@pppoe.service']),
    ('IPoE server', 'services', ['service ipoe-server'], ['accel-ppp@ipoe.service']),
    ('BGP', 'routing', ['protocols bgp', 'vrf name * protocols bgp'], ['frr.service']),
    ('OSPF', 'routing', ['protocols ospf', 'protocols ospfv3'], ['frr.service']),
    ('BFD', 'routing', ['protocols bfd'], ['frr.service']),
    ('VRRP', 'availability', ['high-availability vrrp'], ['keepalived.service']),
    ('HAProxy', 'availability', ['load-balancing haproxy'], ['haproxy.service']),
    ('Several uplinks', 'availability', ['load-balancing wan'], ['vyos-wan-load-balance.service']),
    ('Connection sync', 'availability', ['service conntrack-sync'], ['conntrackd.service']),
    ('Certificates', 'services', ['pki certificate'], []),
    ('Containers', 'services', ['container name'], []),
    ('Web proxy', 'services', ['service webproxy'], ['squid.service']),
    ('Blocklists', 'rules', ['firewall group remote-group *'], ['vyos-domain-resolver.service']),
    ('Suricata', 'events', ['service suricata'], ['suricata.service']),
    ('SNMP', 'services', ['service snmp'], ['snmpd.service']),
    ('LLDP', 'services', ['service lldp'], ['lldpd.service']),
    ('mDNS repeater', 'services', ['service mdns repeater'], ['avahi-daemon.service']),
    ('Broadcast relay', 'services', ['service broadcast-relay'], ['udp-broadcast-relay@*']),
    ('NDP proxy', 'services', ['service ndp-proxy'], ['ndppd.service']),
    ('IGMP proxy', 'services', ['protocols igmp-proxy'], ['igmpproxy.service']),
    ('TFTP', 'services', ['service tftp-server'], ['tftpd@*']),
    ('Serial consoles', 'services', ['service console-server'], ['conserver-server.service']),
    ('stunnel', 'services', ['service stunnel'], ['stunnel.service']),
    ('sFlow', 'services', ['system sflow'], ['hsflowd.service']),
    ('node_exporter', 'services', ['service monitoring prometheus node-exporter'], ['node_exporter.service']),
    ('frr_exporter', 'services', ['service monitoring prometheus frr-exporter'], ['frr_exporter.service']),
    ('blackbox_exporter', 'services', ['service monitoring prometheus blackbox-exporter'], ['blackbox_exporter.service']),
    ('Telegraf', 'services', ['service monitoring telegraf'], ['telegraf.service']),
    ('Zabbix agent', 'services', ['service monitoring zabbix-agent'], ['zabbix-agent2.service']),
]
LOGGED = ('BGP', 'OSPF', 'IPsec', 'VRRP', 'OpenVPN', 'WireGuard')  # their ups and downs are events already


def _exists(tree, path):
    if not path:
        return 'disable' not in tree
    head, *rest = path
    if head == '*':
        return any(_exists(node, rest) for node in tree.values())
    return head in tree and _exists(tree[head], rest)


def health(tree, status, now=None):
    """[{name, page, state: ok, problem or unknown, facts, problems}]. The words in `problems` stay the same while
    the problem does, `facts` may change every time"""
    now = now or time.time()
    status = status or {}
    known = {u['unit']: u for u in status.get('units', [])}
    out = []
    for name, page, paths, patterns in SERVICES:
        if not any(_exists(tree, path.split()) for path in paths):
            continue
        mine = [u for u in known.values() if any(fnmatch.fnmatchcase(u['unit'], x) for x in patterns)]
        found = DETAILS.get(name, lambda *_: ([], []))(status, tree, now)
        facts, problems = found or ([], [])
        problems = [*_units(mine), *problems]
        since = max((u['since'] for u in mine), default=0)
        out.append({'name': name, 'page': page, 'facts': facts, 'problems': problems, 'since': since,
                    'state': 'problem' if problems else 'ok' if mine or facts else 'unknown'})
    out += _router(status, now)
    return sorted(out, key=lambda x: x['state'] != 'problem')


def _units(mine):
    for u in mine:
        if u['state'] in ('failed', 'inactive', 'deactivating'):
            yield f"{u['unit'].removesuffix('.service')} is not running"
        elif u['state'] == 'activating':
            yield f"{u['unit'].removesuffix('.service')} does not get started"


def _router(status, now):
    out = []

    def add(name, facts, problems):
        out.append({'name': name, 'page': 'system', 'facts': facts, 'problems': problems, 'since': 0,
                    'state': 'problem' if problems else 'ok'})
    if 'unsaved' in status:
        lost = status['unsaved'] and now - status['unsaved'] > 900  # someone may still be working on it
        add('Config', [] if status['unsaved'] else ['saved'],
            ['a change is not saved, a restart would undo it'] if lost else [])
        if status['unsaved'] and not lost:
            out[-1]['facts'] = ['changed a moment ago, not saved yet']
    if status.get('version'):
        add('VyOS', [f"version {status['version']}"] + ([f"{status['update']} is available"] if status.get('update') else []), [])
    if status.get('disk'):
        share = 100 * status['disk']['used'] / max(1, status['disk']['size'])
        add('Disk', [f'{share:.0f} % used'], ['nearly full'] if share > 90 else [])
    if status.get('memory'):
        share = 100 - 100 * status['memory']['available'] / max(1, status['memory']['total'])
        add('Memory', [f'{share:.0f} % used'], ['nearly full'] if share > 95 else [])
    if 'load' in status and status.get('cores'):
        busy = 100 * status['load'] / status['cores']
        add('Processor', [f'{busy:.0f} % busy in the last 5 minutes'], ['has too much to do'] if busy > 150 else [])
    return out


def _share(part, whole):
    return f'{100 * part / whole:.0f} %'


def _dns(status, *_):
    d = status.get('dns')
    if not d:
        return None
    facts, problems = [f"{d.get('questions', 0):,.0f} questions"], []
    answered = d.get('hits', 0) + d.get('misses', 0)
    if answered:
        facts.append(f"{_share(d.get('hits', 0), answered)} from the cache")
    # Counted since the service started. Below 100 a single dead domain weighs too much
    if d.get('asked', 0) >= 100:
        facts.append(f"{_share(d.get('timeouts', 0), d['asked'])} of the questions to other servers without an answer")
        if d.get('timeouts', 0) > 0.2 * d['asked']:
            problems.append('other servers often do not answer')
    if d.get('questions', 0) >= 100 and d.get('failed', 0) > 0.2 * d['questions']:
        problems.append('many questions fail')
    return facts, problems


def _dynamic(status, *_):
    found = status.get('dynamic_dns')
    return found and ([f"{x['host']} is {x.get('address') or 'unknown'}" + (f", updated {x['updated']}" if x.get('updated') else '')
                       for x in found], [f"the update of {x['host']} fails" for x in found if not x['good']])


def _clock(status, *_):
    c = status.get('clock')
    return c and ([f"follows {c['source']}, off by {abs(c['offset']) * 1000:.1f} ms"] if c['good'] else [],
                  [] if c['good'] else ['no time server can be used'])


def _ranges(status, *_):
    found = [r for r in status.get('ranges', []) if r['size']]
    return ([f"{r['name']}: {r['used']} of {r['size']} addresses" for r in found],
            [f"the range of {r['name']} is nearly full" for r in found if r['used'] >= 0.9 * r['size']])


def _wireguard(status, tree, now):
    found = status.get('wireguard')
    return found and ([f'{len(active_peers(status, now))} of {len(found)} peers active'], [])


def active_peers(status, now):
    return {w['public_key'] for w in status.get('wireguard', []) if now - w['handshake'] < RECENT}


def _ipsec(status, *_):
    found = status.get('ipsec')
    return found and ([f"{sum(c['up'] for c in found)} of {len(found)} connections up"],
                      [f"{c['name']} is down" if not c['up'] else f"{c['name']}: a tunnel is down" for c in found
                       if not c['up'] or not all(t['up'] for t in c.get('tunnels', []))])


def _openvpn(status, *_):
    found = status.get('openvpn')
    return found and ([f"{sum(len(o.get('clients', [])) for o in found)} connected"],
                      [f"{o['interface']} is down" for o in found if not o['up']])


def _vrrp(status, *_):
    found = status.get('vrrp')
    return found and ([f"{v['group']}: {v['state']}" for v in found],
                      [f"group {v['group']} has a fault" for v in found if v['state'] not in ('master', 'backup')])


def _sessions(server):
    def count(status, *_):
        return [f"{s['count']} connected" for s in status.get('sessions', []) if s['server'] == server], []
    return count


def _neighbors(protocol):
    def show(status, *_):
        found = [n for n in status.get('neighbors', []) if n['protocol'] == protocol]
        return ([f"{sum(n['up'] for n in found)} of {len(found)} neighbours up"] if found else [],
                [f"neighbour {n['address']} is down" for n in found if not n['up']])
    return show


def _backends(status, *_):
    found = status.get('backends')
    return found and ([f"{b['backend']}/{b['server']}: {b['state'].lower()}" for b in found],
                      [f"{b['backend']}/{b['server']} is down" for b in found if b['state'].startswith('DOWN')])


def _uplinks(status, *_):
    found = status.get('uplinks')
    return found and ([f"{u['interface']}: {'up' if u['up'] else 'down'}" for u in found],
                      [f"{u['interface']} is down" for u in found if not u['up']])


def _certificates(status, tree, now):
    found = status.get('certificates')

    def left(c):
        return f"{c['name']}: {(c['until'] - now) / DAY:.0f} days left"
    return found and ([left(c) for c in sorted(found, key=lambda c: c['until']) if c['until'] > now],
                      [f"{c['name']} " + ('has expired' if c['until'] <= now else 'expires soon')
                       for c in found if c['until'] - now < SHORT])


def _containers(status, *_):
    found = status.get('containers')
    return found and ([f"{c['name']}: {c['state']}" for c in found],
                      [f"{c['name']} is not running" for c in found if c['state'] != 'running'])


def _suricata(status, tree, now):
    found = status.get('suricata')
    kinds = tree['service']['suricata'].get('log', {}).get('eve', {}).get('type')
    problems = ['its log leaves out the alerts'] if kinds and 'alert' not in kinds else []
    if not found:
        return [], problems
    if not found['rules']:
        return [], [*problems, 'it has no rules, so it finds nothing. "update suricata" on the router fetches them']
    age = now - found.get('updated', now)
    if age > OLD:
        problems.append('its rules are older than a month. "update suricata" on the router fetches new ones')
    return [f"{found['rules']:,} rules, {_age(age)}"], problems


def _age(seconds):
    if seconds < 7200:
        return f'{max(0, seconds) / 60:.0f} minutes old'
    return f'{seconds / DAY:.0f} days old' if seconds >= 2 * DAY else f'{seconds / 3600:.0f} hours old'


def _lists(status, tree, now):
    groups, found = tree['firewall']['group']['remote-group'], {x['name']: x for x in status.get('lists', [])}
    usual = next(iter(tree['firewall'].get('global-options', {}).get('resolver-interval', {})), '300')
    facts, problems = [], []
    for name, group in groups.items():
        if name not in found:
            continue
        x = found[name]
        blocked = _blocked_by(name, status, tree)
        age = now - x.get('updated', now)
        facts.append(f"{name}: {x['entries']:,} entries" + (f', {_age(age)}' if 'updated' in x else '')
                     + (f', {blocked:,} packets blocked' if blocked is not None else ''))
        if not x['entries']:
            problems.append(f'{name} is empty')
        elif age > max(DAY, 3 * _seconds(next(iter(group.get('interval', {})), usual))):
            problems.append(f'{name} has not been updated for too long')
    return facts, problems


def _seconds(text):
    """'300' or '1d12h', as VyOS writes it"""
    return int(text) if text.isdigit() else sum(
        int(n) * {'s': 1, 'm': 60, 'h': 3600, 'd': DAY, 'w': 7 * DAY}[unit] for n, unit in re.findall(r'(\d+)([smhdw])', text))


def _blocked_by(name, status, tree):
    """Packets since the firewall was last loaded; None if no rule blocks with this list"""
    counted = {(r['family'], r['ruleset'], r['rule']): r['packets'] for r in status.get('rules', [])}
    out = None
    for family in ('ipv4', 'ipv6'):
        for kind, nodes in tree['firewall'].get(family, {}).items():
            for sub, ruleset in nodes.items():
                for number, rule in ruleset.get('rule', {}).items():
                    used = any(name in rule.get(side, {}).get('group', {}).get('remote-group', {}) for side in ('source', 'destination'))
                    if used and {'drop', 'reject'} & set(rule.get('action', {})) and 'disable' not in rule:
                        out = (out or 0) + counted.get((family, sub if kind == 'name' else f'{kind} {sub}', number), 0)
    return out


DETAILS = {
    'DNS forwarding': _dns, 'Dynamic DNS': _dynamic, 'Time (NTP)': _clock, 'DHCP server': _ranges,
    'WireGuard': _wireguard, 'IPsec': _ipsec, 'OpenVPN': _openvpn, 'VRRP': _vrrp, 'BGP': _neighbors('BGP'),
    'OSPF': _neighbors('OSPF'), 'BFD': _neighbors('BFD'), 'HAProxy': _backends, 'Several uplinks': _uplinks,
    'Certificates': _certificates, 'Containers': _containers, 'Suricata': _suricata, 'Blocklists': _lists, 'OpenConnect': _sessions('openconnect'), 'L2TP': _sessions('l2tp'),
    'SSTP': _sessions('sstp'), 'PPTP': _sessions('pptp'), 'PPPoE server': _sessions('pppoe'), 'IPoE server': _sessions('ipoe')}


def changes(tree, before, after, now):
    """What is different from the report before: [(kind, is it a problem, text)]. Mostly things that no log mentions"""
    if not before:
        return []
    out = []
    names = {q['public-key']: name for i in tree.get('interfaces', {}).get('wireguard', {}).values()
             for name, q in ((n, {k: next(iter(v), '') for k, v in p.items()}) for n, p in i.get('peer', {}).items())
             if 'public-key' in q}
    if 'wireguard' in before and 'wireguard' in after:
        old, new = active_peers(before, before['time']), active_peers(after, now)
        known = {w['public_key'] for w in after['wireguard']}
        out += [('connection', False, f'WireGuard peer {names.get(k, k[:8])} connected') for k in sorted(new - old)]
        out += [('connection', False, f'WireGuard peer {names.get(k, k[:8])} is quiet') for k in sorted((old - new) & known)]
    if 'openvpn' in before and 'openvpn' in after:
        old, new = ({(c['name'], o['interface']) for o in x['openvpn'] for c in o.get('clients', [])} for x in (before, after))
        out += [('connection', False, f'{name} disconnected from {interface}') for name, interface in sorted(old - new)]
    old, new = ({h['name']: h for h in health(tree, s, t)} for s, t in ((before, before['time']), (after, now)))
    for name in new:
        if name in LOGGED or name not in old or 'unknown' in (old[name]['state'], new[name]['state']):
            continue
        was, now_is = old[name]['problems'], new[name]['problems']
        out += [('health', True, f'{name}: {x}') for x in now_is if x not in was]
        out += [('health', False, f'{name}: fine again, before: {x}') for x in was if x not in now_is]
    return out
