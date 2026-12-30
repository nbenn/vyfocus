"""The last minutes of a few numbers, and whether somebody is looking at them.

Kept in memory only. The page asks every 2 seconds while it is visible. As long as it does, the answer to the exporter
says that it should send more often.
"""
import collections
import threading
import time

EVERY = 2       # seconds between two samples while somebody looks
WATCHED = 10    # seconds since the page has asked
KEEP = 180      # seconds
STORE = 8       # seconds between two writes to the disk while somebody looks. Less than 10, the usual interval
RECENT = 10     # seconds that count for "right now"
MOST = 40       # rules. The page shows fewer, without those that VyOS has added itself


class Live:
    def __init__(self):
        self.samples = collections.defaultdict(collections.deque)  # {router: [(time, status)]}
        self.asked = {}
        self.stored = {}
        self.lock = threading.Lock()

    def add(self, router, status, now=None):
        """-> seconds until the exporter should send again, None if nobody looks"""
        now = now or time.time()
        with self.lock:
            kept = self.samples[router]
            if kept and status.get('uptime', 0) < kept[-1][1].get('uptime', 0):
                kept.clear()  # it has restarted, and counts from 0
            kept.append((now, {k: status[k] for k in ('uptime', 'interfaces', 'processor', 'memory', 'rules') if k in status}))
            while kept[0][0] < now - KEEP:
                kept.popleft()
        return EVERY if now - self.asked.get(router, 0) < WATCHED else None

    def due(self, router, now=None):
        """Should the numbers that have just come go to the disk? Always, except for those in between while somebody looks"""
        now = now or time.time()
        with self.lock:
            if now - self.asked.get(router, 0) < WATCHED and 0 <= now - self.stored.get(router, 0) < STORE:
                return False
            self.stored[router] = now
            return True

    def show(self, router, now=None):
        """Rates between the samples, None if there are not enough. Notes that somebody looks"""
        now = now or time.time()
        self.asked[router] = now
        with self.lock:
            kept = [s for s in self.samples[router] if s[0] >= now - KEEP]
        if len(kept) < 2 or 'interfaces' not in kept[-1][1]:
            return None
        pairs = [(old, new, new['uptime'] - old['uptime']) for (_, old), (_, new) in zip(kept, kept[1:])
                 if 'uptime' in old and 'uptime' in new]
        if len(pairs) != len(kept) - 1 or any(seconds <= 0 for _, _, seconds in pairs):
            return None
        counts = [{i['name']: i for i in s.get('interfaces', [])} for _, s in kept]
        out = {}
        for name in counts[-1]:
            out[name] = {key: [_rate(old.get(name), new.get(name), field, seconds, 8)
                               for old, new, (_, _, seconds) in zip(counts, counts[1:], pairs)]
                         for key, field in (('rx', 'received'), ('tx', 'sent'))}
        return {'times': [t for t, _ in kept[1:]], 'interfaces': out, 'cpu': _busy(pairs[-1]),
                'memory': kept[-1][1].get('memory'), 'rules': _rules(kept)}


def _rate(old, new, field, seconds, factor=1):
    """None if one of them is missing, or the counter has started again"""
    if not old or not new or new[field] < old[field]:
        return None
    return round((new[field] - old[field]) / seconds * factor, 1)


def _busy(pair):
    """Percent of the processor, all cores together"""
    old, new = (s.get('processor') for s in pair[:2])
    if not old or not new:
        return None
    busy, idle = (new[k] - old[k] for k in ('busy', 'idle'))
    return round(100 * busy / (busy + idle), 1) if busy >= 0 and idle >= 0 and busy + idle > 0 else None


def _rules(kept):
    """The rules that apply most right now, by packets per second"""
    newest, last = kept[-1]
    first = next((s for t, s in kept[:-1] if t >= newest - RECENT), kept[-2][1])
    seconds = last['uptime'] - first['uptime']
    before = {(r['family'], r['ruleset'], r['rule']): r for r in first.get('rules', [])}
    found = []
    for r in last.get('rules', []):
        rate = _rate(before.get((r['family'], r['ruleset'], r['rule'])), r, 'packets', seconds)
        if rate:
            found.append({k: r[k] for k in ('family', 'ruleset', 'rule', 'action')} | {'packets': rate})
    return sorted(found, key=lambda r: -r['packets'])[:MOST]
