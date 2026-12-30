"""Everything that may leave the router. `clean` keeps these fields and nothing else, on the router and again on the
server, so keys cannot get into it by accident. A part that is missing could not be read, usually because it isn't configured.
"""
from ..config import ConfigError

NUMBER, TEXT, FLAG = 'number', 'text', 'flag'
SHAPE = {
    'version': TEXT, 'uptime': NUMBER, 'disk': {'size': NUMBER, 'used': NUMBER},
    'memory': {'total': NUMBER, 'available': NUMBER}, 'load': NUMBER, 'cores': NUMBER,
    'processor': {'busy': NUMBER, 'idle': NUMBER},  # seconds since the start, of all cores
    'interfaces': [{'name': TEXT, 'received': NUMBER, 'sent': NUMBER}],
    # Counters start at 0 whenever VyOS loads the firewall, so after every change of it
    'rules': [{'family': TEXT, 'ruleset': TEXT, 'rule': TEXT, 'action': TEXT, 'packets': NUMBER, 'bytes': NUMBER}],
    'leases': [{'address': TEXT, 'name': TEXT, 'mac': TEXT, 'pool': TEXT, 'end': NUMBER}],
    'wireguard': [{'interface': TEXT, 'public_key': TEXT, 'endpoint': TEXT, 'handshake': NUMBER,
                   'received': NUMBER, 'sent': NUMBER}],
    'ipsec': [{'name': TEXT, 'up': FLAG, 'tunnels': [{'name': TEXT, 'up': FLAG}]}],
    'openvpn': [{'interface': TEXT, 'up': FLAG, 'clients': [
        {'name': TEXT, 'address': TEXT, 'tunnel': TEXT, 'since': TEXT, 'received': TEXT, 'sent': TEXT}]}],
    'vrrp': [{'group': TEXT, 'interface': TEXT, 'state': TEXT, 'priority': NUMBER, 'since': NUMBER}],
    'units': [{'unit': TEXT, 'state': TEXT, 'since': NUMBER}],
    'dns': {'questions': NUMBER, 'hits': NUMBER, 'misses': NUMBER, 'failed': NUMBER, 'asked': NUMBER, 'timeouts': NUMBER},
    'dynamic_dns': [{'host': TEXT, 'address': TEXT, 'good': FLAG, 'updated': TEXT}],
    'ranges': [{'name': TEXT, 'size': NUMBER, 'used': NUMBER}],
    'clock': {'source': TEXT, 'offset': NUMBER, 'good': FLAG},
    'certificates': [{'name': TEXT, 'until': NUMBER}],
    'backends': [{'backend': TEXT, 'server': TEXT, 'state': TEXT}],
    'uplinks': [{'interface': TEXT, 'up': FLAG}],
    'containers': [{'name': TEXT, 'state': TEXT}],
    'sessions': [{'server': TEXT, 'count': NUMBER}],
    'neighbors': [{'protocol': TEXT, 'address': TEXT, 'up': FLAG, 'state': TEXT}],
    'lists': [{'name': TEXT, 'entries': NUMBER, 'updated': NUMBER}],
    'suricata': {'rules': NUMBER, 'updated': NUMBER},
    'unsaved': NUMBER,  # when the oldest change was made that a restart would lose, 0 if there is none
    'update': TEXT,     # a newer version of VyOS, if the config asks to look for one
}
PACKET = {'family': TEXT, 'ruleset': TEXT, 'rule': TEXT, 'in': TEXT, 'out': TEXT, 'source': TEXT, 'target': TEXT,
          'protocol': TEXT, 'port': TEXT}
ALERT = {'name': TEXT, 'id': NUMBER, 'category': TEXT, 'severity': NUMBER, 'interface': TEXT, 'source': TEXT,
         'target': TEXT, 'protocol': TEXT, 'port': TEXT}
MOST = 20_000  # entries in a list


def clean(data, shape):
    """Only what the shape has; ConfigError if something has the wrong type"""
    if isinstance(shape, dict):
        if not isinstance(data, dict):
            raise ConfigError('this is not a status')
        return {k: clean(data[k], s) for k, s in shape.items() if data.get(k) is not None}
    if isinstance(shape, list):
        if not isinstance(data, list) or len(data) > MOST:
            raise ConfigError('this is not a status')
        return [clean(x, shape[0]) for x in data]
    if shape == TEXT and isinstance(data, str):
        return data[:200]
    if shape == FLAG and isinstance(data, bool):
        return data
    if shape == NUMBER and isinstance(data, (int, float)) and not isinstance(data, bool) and abs(data) < 1e18:
        return data
    raise ConfigError('this is not a status')
