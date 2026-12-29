"""Runs on the router, and sends what it is doing and what has happened in the formats of Prometheus and Loki.

It only reads, and needs nothing but Python. shape.py: what leaves the router. numbers.py: collects the current state.
journal.py: collects events. metrics.py: the names of the metrics. cli.py: settings and sending.
"""
