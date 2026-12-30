"""What has happened on the router: blocked packets, alerts of Suricata, logins, config changes, connections, health.

`collect` reads the journal of a span of time and gives entries for Loki. Only sentences composed here, the names of
alerts, and the addresses of blocked packets and alerts leave the router, never lines of the log.
"""
import datetime
import fnmatch
import ipaddress
import json
import os
import re

from .numbers import HOOKS
from .shape import ALERT, PACKET, clean

LINES = 50_000  # of the journal in one span, the newest
STATES = {'INV': 'invalid', 'EST': 'established', 'REL': 'related'}

# (part of the unit, pattern, kind, is it a problem, sentence). The first that fits counts
MESSAGES = [(unit, re.compile(pattern), kind, bad, text) for unit, pattern, kind, bad, text in (
    ('ssh', r'^Accepted \S+ for (\S+) from (\S+) port', 'login', False, '{0} logged in from {1}'),
    # No name if there is no such user: people type passwords there by mistake
    ('ssh', r'^Invalid user .*from (\S+) port \d+$', 'login', True, 'failed login from {0}, no such user'),
    ('ssh', r'^Failed \S+ for (?!invalid user)(\S+) from (\S+) port', 'login', True, 'failed login as {0} from {1}'),
    ('ssh', r'^Connection (?:closed|reset) by authenticating user (\S+) (\S+) port', 'login', True,
     'login as {0} from {1} given up'),
    ('sshguard', r'Blocking "([0-9a-fA-F.:]+)\S*" for', 'login', True, '{0} shut out after attacks on SSH'),
    ('frr', r'%ADJCHANGE: neighbor ([^\s(]+)\S* in vrf \S+ Up', 'connection', False, 'BGP neighbour {0} up'),
    ('frr', r'%ADJCHANGE: neighbor ([^\s(]+)\S* in vrf \S+ Down ?(.*)', 'connection', True, 'BGP neighbour {0} down: {1}'),
    ('frr', r'AdjChg: Nbr ([^\s(]+)\S* on ([^\s:]+)\S* \S+ -> Full', 'connection', False, 'OSPF neighbour {0} on {1} up'),
    ('frr', r'AdjChg: Nbr ([^\s(]+)\S* on ([^\s:]+)\S* Full -> Down', 'connection', True, 'OSPF neighbour {0} on {1} down'),
    ('strongswan', r'IKE_SA (\S+?)\[\d+\] established between', 'connection', False, 'IPsec connection {0} up'),
    ('strongswan', r'deleting IKE_SA (\S+?)\[\d+\] between', 'connection', True, 'IPsec connection {0} closed'),
    ('strongswan', r'received (AUTHENTICATION_FAILED|NO_PROPOSAL_CHOSEN|TS_UNACCEPTABLE) notify', 'connection', True,
     'IPsec: the other side refuses, {0}'),
    ('strongswan', r'giving up after \d+ retransmits', 'connection', True, 'IPsec: the other side does not answer'),
    ('keepalived', r'\((\S+)\) Entering (MASTER|BACKUP) STATE', 'connection', False, 'VRRP group {0} is now {1}'),
    ('keepalived', r'\((\S+)\) Entering FAULT STATE', 'connection', True, 'VRRP group {0} has a fault'),
    ('ppp@', r'^local +IP address', 'connection', False, '{unit} connected'),
    ('ppp@', r'^Connection terminated', 'connection', True, '{unit} disconnected'),
    ('ppp@', r'authentication failed', 'connection', True, '{unit}: the provider refuses the login'),
    ('dhclient@', r'^No DHCPOFFERS received', 'connection', True, '{unit}: no answer from a DHCP server'),
    ('openvpn@', r'\[([^\]]+)\] Peer Connection Initiated with', 'connection', False, '{0} connected to {unit}'),
    ('openvpn@', r'TLS handshake failed|AUTH_FAILED', 'connection', True, '{unit}: a connection failed'),
    ('ocserv', r'main\[([^\]]+)\]:?\S* user logged in', 'connection', False, '{0} connected to OpenConnect'),
    ('ocserv', r'main\[([^\]]+)\]:?\S* user disconnected', 'connection', False, '{0} disconnected from OpenConnect'),
    ('kea-dhcp', r'ALLOC_ENGINE_V[46]_ALLOC_FAIL', 'health', True, 'DHCP: no free address for a device'),
    ('chrony', r"^Can't synchronise", 'health', True, 'the clock has no time server'),
    ('chrony', r'^System clock wrong by (\S+) seconds', 'health', True, 'the clock was wrong by {0} seconds'),
    ('kernel', r'Out of memory: Killed process \d+ \((.+?)\)', 'health', True, 'out of memory, {0} was stopped'),
    ('kernel', r'nf_conntrack: table full', 'health', True, 'too many connections, new ones are dropped'),
    ('kernel', r'I/O error, dev (\w+)', 'health', True, 'disk {0} has read or write errors'),
    ('kernel', r'EXT4-fs error \(device (\w+)\)', 'health', True, 'the file system on {0} is damaged'),
    ('kernel', r'temperature above threshold', 'health', True, 'the processor is too hot'),
    ('kernel', r'\b((?:eth|wlan|wwan)\d+):? (?:NIC )?[Ll]ink is (?:[Dd]own)', 'connection', True, '{0}: cable or link lost'),
    ('kernel', r'\b((?:eth|wlan|wwan)\d+):? (?:NIC )?[Ll]ink is (?:[Uu]p)', 'connection', False, '{0}: link is back'),
    ('systemd', r"^(\S+)\.service: Failed with result '([\w-]+)'", 'health', True, 'service {0} failed: {1}'),
)]
UNITS = re.compile('|'.join(fnmatch.translate(u) for u in (
         'ssh.service', 'ssh@*.service', 'sshguard.service', 'frr.service', 'strongswan.service', 'keepalived.service',
         'ppp@*.service', 'dhclient@*.service', 'openvpn@*.service', 'ocserv.service', 'isc-kea-dhcp*-server.service',
         'chrony.service')))


def collect(run, since, until):
    """[(time in microseconds, {kind, level}, text)] by time. since, until: in seconds, `until` itself is left out"""
    out = []

    def add(time, kind, bad, text):
        if since * 1_000_000 <= time < until * 1_000_000:
            out.append((time, {'kind': kind, 'level': 'warning' if bad else 'info'}, text))
    for time, entry, text in _journal(run, since, until):
        unit, program = entry.get('_SYSTEMD_UNIT') or '', str(entry.get('SYSLOG_IDENTIFIER') or '')
        source = ('kernel' if entry.get('_TRANSPORT') == 'kernel' else 'systemd' if program == 'systemd' else
                  unit if UNITS.match(unit) else '')
        packet = blocked_packet(text) if source == 'kernel' else None
        found = message(source, text) if source else None
        if packet:
            add(time, 'blocked', False, _line(packet, PACKET))
        elif found:
            add(time, *found)
        # Without the text: it could be anything. For SSH see the logins
        if entry.get('PRIORITY') in ('0', '1', '2', '3') and program and not program.startswith('sshd'):
            add(time, 'error', False, f'{program[:60]} has logged errors')
    for time, text in _commits(run):
        add(time * 1_000_000, 'config', False, text)
    for time, alert in _alerts(run, since, until):
        add(time, 'alert', alert['severity'] == 1, _line(alert, ALERT))
    boot = re.search(r'^btime (\d+)', run('cat', '/proc/stat') or '', re.M)
    if boot:
        add(int(boot[1]) * 1_000_000, 'health', False, 'the router started')
    return sorted(out, key=lambda e: e[0])


def _line(entry, shape):
    return json.dumps(clean(entry, shape), separators=(',', ':'))


def _alerts(run, since, until):
    """From the log that Suricata writes for programs, one JSON object in a line"""
    log = re.search(r'^ +filetype: (\S+).*\n +filename: (\S+)', run('cat', '/run/suricata/suricata.yaml') or '', re.M)
    if not log:
        return
    if log[1] == 'syslog':
        lines = [text for _, _, text in _journal(run, since, until, '--unit', 'suricata.service')]
    else:
        folder, name = os.path.split(os.path.join('/var/log/suricata', log[2]))
        # The file gets a new name when it is full, so there can be two for this span
        files = run('find', folder, '-maxdepth', '1', '-name', name + '*', '-newermt', f'@{since}')
        # The file can be large, with much else in it: awk keeps only the newest alerts
        lines = (run('awk', f'/"event_type":"alert"/ {{a[n++ % {LINES}] = $0}} '
                            f'END {{for (i = n > {LINES} ? n - {LINES} : 0; i < n; i++) print a[i % {LINES}]}}',
                     *files.splitlines()) or '').splitlines() if files else []
    for line in lines:
        try:
            entry = json.loads(line[line.index('{'):])
            if entry['event_type'] != 'alert':
                continue
            alert, ports = entry['alert'], [entry[k] for k in ('src_port', 'dest_port') if entry.get(k)]
            yield round(datetime.datetime.fromisoformat(entry['timestamp']).timestamp() * 1_000_000), {
                'name': alert['signature'], 'id': alert['signature_id'], 'category': alert.get('category') or '',
                'severity': alert['severity'], 'interface': entry.get('in_iface', ''),
                # It writes IPv6 addresses with all their zeros
                **{k: str(ipaddress.ip_address(entry[x])) for k, x in (('source', 'src_ip'), ('target', 'dest_ip'))},
                'protocol': entry.get('proto', '').lower(),
                # An alert can be about a reply. The service has the lower port, nearly always
                'port': str(min(ports)) if ports else ''}
        except (ValueError, KeyError, TypeError, AttributeError):
            continue


def _journal(run, since, until, *what):
    """[(time, fields, text)]. All of it at once: each call of journalctl opens every file of the journal"""
    answer = run('journalctl', '--quiet', '--output=json',
                 '--output-fields=MESSAGE,PRIORITY,_TRANSPORT,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER',
                 f'--since=@{since}', f'--until=@{until}', f'--lines={LINES}', *what)
    if answer is None:
        raise OSError('the journal cannot be read')
    out = []
    for line in answer.splitlines():
        try:
            entry = json.loads(line)
            time, text = int(entry['__REALTIME_TIMESTAMP']), entry.get('MESSAGE')
        except (ValueError, KeyError, TypeError):
            continue
        out.append((time, entry, text if isinstance(text, str) else ''))  # what isn't plain text comes as a list of numbers
    return out


def blocked_packet(text):
    """The prefix comes from VyOS (nft_rule and nft_default_rule in its template.py), the rest from the kernel"""
    start = re.match(r'\[(?:(?:ipv[46])?-?(NAM-|FWD-|INP-|OUT-|PRE-|zone_)(.+)-(\d+|default)-[DR]'
                     r'|STATE-POLICY-(INV|EST|REL)-[DR])\] ?IN=', text)
    if not start:
        return None
    fields = {}
    for word in text[start.end() - 3:].split():
        key, equals, value = word.partition('=')
        if equals:
            fields.setdefault(key, value)  # the error of an ICMP packet has a second packet inside
    if 'SRC' not in fields:
        return None
    hook, name, rule, state = start.groups()
    hook = (hook or '').strip('-_')
    protocol = fields.get('PROTO', '').lower()
    return {
        'family': 'ipv6' if ':' in fields['SRC'] else 'ipv4',
        'ruleset': 'state-policy' if state else f'zone {name}' if hook == 'zone' else
                   f'{HOOKS[hook]} {name}' if hook in HOOKS else name,
        'rule': STATES[state] if state else rule,
        'in': fields.get('IN', ''), 'out': fields.get('OUT', ''), 'source': fields['SRC'],
        'target': fields.get('DST', ''), 'protocol': protocol, 'port': fields.get('DPT', '')}


def message(unit, text):
    """(kind, is it a problem, sentence) or None"""
    for part, pattern, kind, bad, sentence in MESSAGES:
        found = pattern.search(text) if part in unit else None
        if found:
            name = unit.partition('@')[2].removesuffix('.service')
            words = [g.lower() if g in ('MASTER', 'BACKUP') else g for g in found.groups()]
            return kind, bad, sentence.format(*words, unit=name).strip(': ')[:200]
    return None


def _commits(run):
    """The commit log of VyOS: |time|user|how|comment|"""
    out = []
    for line in (run('cat', '/config/archive/commits') or '').splitlines()[:50]:
        parts = line.strip().strip('|').split('|')
        if len(parts) == 4 and parts[0].isdigit():
            time, user, how, comment = parts
            comment = '' if comment == 'commit' else ': ' + comment.replace('%%', '|')
            out.append((int(time), f'{user} changed the config ({how}){comment}'))
    return out
