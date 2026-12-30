"""The numbers as metrics of Prometheus. The names are those of github.com/shedrachokonofua/vyos-exporter where it has the same.

TABLE says for each part of the status which metric has which field. The server reads it the other way round.
"""
from typing import NamedTuple

G, C = 'gauge', 'counter'


class Metric(NamedTuple):
    name: str
    type: str
    field: str          # of the entry: the value. '' is always 1
    help: str
    more: tuple = ()    # fields that are labels, but don't tell entries apart
    fixed: tuple = ()   # labels that are always the same
    personal: bool = False  # about devices and people: only for vyfocus, not for Prometheus


# part: (fields that tell its entries apart, metrics). LABELS has the labels that are called differently from the field
LABELS = {('interfaces', 'name'): 'interface', ('units', 'unit'): 'service', ('ranges', 'name'): 'pool', ('ipsec', 'name'): 'connection',
          ('ipsec_tunnels', 'name'): 'tunnel'}
TABLE = {
    'system': ((), [
        Metric('vyos_system_info', G, '', 'Version of VyOS', ('version',)),
        Metric('vyos_system_update_info', G, '', 'A newer version of VyOS', ('update',)),
        Metric('vyos_uptime_seconds', G, 'uptime', 'Time since the start'),
        Metric('vyos_load_average', G, 'load', 'Processes that run or wait', fixed=(('window', '5m'),)),
        Metric('vyos_cpu_cores', G, 'cores', 'Number of cores'),
        Metric('vyos_config_unsaved_since_timestamp_seconds', G, 'unsaved',
               'When the oldest change was made that a restart would lose, 0 if there is none')]),
    'memory': ((), [Metric('vyos_memory_bytes', G, s, 'Memory', fixed=(('state', s),)) for s in ('total', 'available')]),
    'processor': ((), [Metric('vyos_cpu_seconds_total', C, s, 'Time of all cores', fixed=(('mode', s),)) for s in ('busy', 'idle')]),
    'interfaces': (('name',), [
        Metric('vyos_interface_bytes_total', C, f, 'Traffic', fixed=(('direction', d),))
        for f, d in (('received', 'receive'), ('sent', 'transmit'))]),
    'disk': ((), [Metric('vyos_filesystem_bytes', G, s, 'The disk with the config and the images', fixed=(('state', s),))
                  for s in ('size', 'used')]),
    'rules': (('family', 'ruleset', 'rule'), [
        Metric(f'vyos_firewall_rule_{f}_total', C, f, f'{f.capitalize()} since the firewall was loaded', ('action',))
        for f in ('packets', 'bytes')]),
    'lists': (('name',), [
        Metric('vyos_firewall_list_entries', G, 'entries', 'Entries of a list from the internet (remote-group)'),
        Metric('vyos_firewall_list_update_timestamp_seconds', G, 'updated', 'When it was fetched')]),
    'leases': (('address',), [
        Metric('vyos_dhcp_lease_info', G, '', 'A device with an address', ('name', 'mac', 'pool'), personal=True),
        Metric('vyos_dhcp_lease_end_timestamp_seconds', G, 'end', 'How long it may keep it', personal=True)]),
    'ranges': (('name',), [
        Metric('vyos_dhcp_pool_addresses', G, f, 'Addresses of a DHCP range', fixed=(('state', s),))
        for f, s in (('size', 'total'), ('used', 'active'))]),
    'wireguard': (('interface', 'public_key'), [
        Metric('vyos_wireguard_latest_handshake_timestamp_seconds', G, 'handshake', 'Last contact, 0 if there was none'),
        Metric('vyos_wireguard_received_bytes_total', C, 'received', 'Bytes from the peer'),
        Metric('vyos_wireguard_sent_bytes_total', C, 'sent', 'Bytes to the peer'),
        Metric('vyos_wireguard_endpoint_info', G, '', 'Address of the peer on the internet', ('endpoint',), personal=True)]),
    'ipsec': (('name',), [Metric('vyos_ipsec_connection_up', G, 'up', 'IPsec connection')]),
    'ipsec_tunnels': (('connection', 'name'), [Metric('vyos_ipsec_tunnel_up', G, 'up', 'Tunnel of an IPsec connection')]),
    'openvpn': (('interface',), [Metric('vyos_openvpn_up', G, 'up', 'OpenVPN interface')]),
    'openvpn_clients': (('interface', 'name', 'address'), [
        Metric('vyos_openvpn_client_info', G, '', 'Who is connected', ('tunnel', 'since', 'received', 'sent'), personal=True)]),
    'sessions': (('server',), [Metric('vyos_vpn_sessions', G, 'count', 'People who are connected')]),
    'vrrp': (('group', 'interface'), [
        Metric('vyos_vrrp_master', G, 'master', 'Is this router the active one', ('state',)),
        Metric('vyos_vrrp_priority', G, 'priority', 'Priority'),
        Metric('vyos_vrrp_last_transition_timestamp_seconds', G, 'since', 'Last change')]),
    'neighbors': (('protocol', 'address'), [
        Metric('vyos_routing_neighbor_up', G, 'up', 'Neighbour of BGP, OSPF or BFD', ('state',))]),
    'units': (('unit',), [
        Metric('vyos_service_up', G, 'up', 'Does this service run', ('state',)),
        Metric('vyos_service_active_enter_timestamp_seconds', G, 'since', 'When it started')]),
    'containers': (('name',), [Metric('vyos_container_up', G, 'up', 'Does this container run', ('state',))]),
    'backends': (('backend', 'server'), [Metric('vyos_haproxy_server_up', G, 'up', 'Server behind HAProxy', ('state',))]),
    'uplinks': (('interface',), [Metric('vyos_uplink_up', G, 'up', 'One of several ways to the internet')]),
    'certificates': (('name',), [Metric('vyos_certificate_expiry_timestamp_seconds', G, 'until', 'End of a certificate')]),
    'dns': ((), [
        Metric('vyos_dns_questions_total', C, 'questions', 'Questions of devices'),
        Metric('vyos_dns_cache_hits_total', C, 'hits', 'Answered from the cache'),
        Metric('vyos_dns_cache_misses_total', C, 'misses', 'Not in the cache'),
        Metric('vyos_dns_outgoing_queries_total', C, 'asked', 'Questions to other servers'),
        Metric('vyos_dns_queries_total', C, 'failed', 'Questions by outcome', fixed=(('outcome', 'servfail'),)),
        Metric('vyos_dns_queries_total', C, 'timeouts', 'Questions by outcome', fixed=(('outcome', 'timeout'),))]),
    'dynamic_dns': (('host', 'address'), [Metric('vyos_dynamic_dns_up', G, 'good', 'Did the last update work', ('updated',))]),
    'clock': ((), [
        Metric('vyos_ntp_synchronized', G, 'good', 'Does the clock follow a time server', ('source',)),
        Metric('vyos_ntp_system_offset_seconds', G, 'offset', 'How far it is off')]),
    'suricata': ((), [
        Metric('vyos_suricata_rules_loaded', G, 'rules', 'Rules of Suricata'),
        Metric('vyos_suricata_rule_update_timestamp_seconds', G, 'updated', 'When they were fetched')]),
}
SYSTEM = ('version', 'update', 'uptime', 'load', 'cores', 'unsaved')
COLLECTED = 'vyos_exporter_collector_success'
INTERVAL = 'X-Vyfocus-Interval'  # in the answer of vyfocus: seconds until it wants the next numbers
OWN = {'seconds': ('vyos_exporter_last_run_seconds', G, 'Duration of the last collection'),
       'cpu': ('vyos_exporter_cpu_seconds_total', C, 'CPU time since the exporter started, with the commands it runs')}


def label(part, field):
    return LABELS.get((part, field), field)


def _entries(status):
    """Every part as a list of entries without lists inside"""
    def up(entries, states):
        return [{**e, 'up': e['state'].startswith(states)} for e in entries]
    out = {k: v if isinstance(v, list) else [v] for k, v in status.items() if k not in SYSTEM}
    out['system'] = [{k: status[k] for k in SYSTEM if k in status}]
    out['ipsec_tunnels'] = [{'connection': c['name'], **t} for c in status.get('ipsec', []) for t in c['tunnels']]
    out['openvpn_clients'] = [{'interface': o['interface'], **c} for o in status.get('openvpn', []) for c in o['clients']]
    out['vrrp'] = [{**e, 'master': e['state'] == 'master'} for e in status.get('vrrp', [])]
    for part, states in (('units', 'active'), ('containers', 'running'), ('backends', ('UP', 'no check'))):
        out[part] = up(status.get(part, []), states)
    return out


def write(status, failed=(), own=None, personal=True):
    """The text format of Prometheus. own: what the exporter itself takes, {seconds, cpu}"""
    entries, families = _entries(status), {}

    def add(name, kind, text, labels, value):
        family = families.setdefault(name, (kind, text, {}))
        # A second value for the same labels would make node_exporter refuse the whole file
        family[2].setdefault(','.join(f'{k}="{_escape(v)}"' for k, v in labels.items()), value)
    for part, (keys, metrics) in TABLE.items():
        for m in metrics:
            for e in entries.get(part, []):
                if (m.field and m.field not in e) or (not m.field and not keys and not any(e.get(f) for f in m.more)) or m.personal > personal:
                    continue
                labels = {label(part, f): e.get(f, '') for f in keys + m.more} | dict(m.fixed)
                add(m.name, m.type, m.help, labels, e[m.field] if m.field else 1)
    for part in [*status, *failed]:
        add(COLLECTED, G, 'Was the answer of VyOS understood', {'collector': part}, part not in failed)
    for key, value in (own or {}).items():
        add(*OWN[key], {}, value)
    lines = []
    for name, (kind, text, series) in families.items():
        lines += [f'# HELP {name} {text}', f'# TYPE {name} {kind}']
        lines += [f'{name}{{{labels}}} {_number(value)}' if labels else f'{name} {_number(value)}' for labels, value in series.items()]
    return '\n'.join(lines) + '\n'


def _escape(value):
    return str(value).replace('\\', r'\\').replace('"', r'\"').replace('\n', r'\n')


def _number(value):
    return str(int(value)) if isinstance(value, bool) else repr(value)


def read(samples):
    """[(name, labels, value)] -> the parts, still to be cleaned. Metrics that TABLE doesn't have are left out"""
    known, parts, collected = {}, {}, set()
    for part, (keys, metrics) in TABLE.items():
        for m in metrics:
            known.setdefault(m.name, []).append((part, keys, m))
    for name, labels, value in samples:
        if name == COLLECTED and value:
            collected.add(labels.get('collector'))
        for part, keys, m in known.get(name, []):
            if any(labels.get(k) != v for k, v in m.fixed):
                continue
            entry = parts.setdefault(part, {}).setdefault(tuple(labels.get(label(part, f), '') for f in keys), {})
            entry.update({f: labels.get(label(part, f), '') for f in keys + m.more})
            if m.field:
                entry[m.field] = int(value) if value == value and abs(value) < 1e18 and value == int(value) else value
    out = {part: list(entries.values()) for part, entries in parts.items()}
    for part, (keys, metrics) in TABLE.items():
        if not keys and part in out:
            out[part] = out[part][0]
        elif keys and part in collected:
            out.setdefault(part, [])  # there are none, which is something else than not knowing
    for e in out.get('ipsec', []):
        e['tunnels'] = [t for t in out.get('ipsec_tunnels', []) if t['connection'] == e['name']]
    for e in out.get('openvpn', []):
        e['clients'] = [c for c in out.get('openvpn_clients', []) if c['interface'] == e['interface']]
    for part, field in (('ipsec', 'up'), ('ipsec_tunnels', 'up'), ('openvpn', 'up'), ('uplinks', 'up'), ('neighbors', 'up'),
                        ('dynamic_dns', 'good'), ('clock', 'good')):
        for e in out.get(part, []) if part != 'clock' else [out.get('clock', {})]:
            if field in e:
                e[field] = bool(e[field])
    return {**out, **out.get('system', {})}
