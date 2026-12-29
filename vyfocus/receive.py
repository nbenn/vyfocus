"""Takes numbers like a Pushgateway and events like Loki. The exporter sends them, but anything that has the same names may"""
import json

from .config import ConfigError
from .exporter import metrics
from .exporter.shape import ALERT, PACKET, SHAPE, TEXT, clean

KINDS = ('login', 'connection', 'health', 'config', 'error')  # with a sentence; `blocked` and `alert` have JSON


def numbers(text):
    """Text format of Prometheus -> what the router is doing, see exporter/shape.py"""
    from prometheus_client.parser import text_string_to_metric_families  # part of the extra `web`
    try:
        samples = [s[:3] for family in text_string_to_metric_families(text) for s in family.samples]
    except (ValueError, KeyError, IndexError) as e:
        raise ConfigError(f'this is not the text format of Prometheus: {str(e)[:100]}') from None
    return clean(metrics.read(samples), SHAPE)


def events(text):
    """Body of a push to Loki -> {router: [(stream, time in microseconds, part, entry)]}. Other kinds are left out"""
    out = {}
    try:
        for stream in json.loads(text)['streams']:
            labels = clean(stream['stream'], {'host': TEXT, 'kind': TEXT, 'level': TEXT})
            found = out.setdefault(labels['host'], [])
            for time, line, *_ in stream['values']:
                entry = _entry(labels, line)
                if entry:
                    found.append((' '.join(labels.values()), int(time) // 1000, *entry))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ConfigError('this is not a push for Loki in JSON, with the label host') from None
    return out


def _entry(labels, line):
    kind = labels.get('kind')
    if kind == 'blocked':
        return 'blocked', clean(json.loads(line), PACKET)
    if kind == 'alert':
        return 'alerts', clean(json.loads(line), ALERT)
    if kind in KINDS:
        return 'events', {'kind': kind, 'bad': labels.get('level') == 'warning', 'text': clean(line, TEXT)}
    return None
