import sys

from vyfocus.exporter import alone


def main():
    if len(sys.argv) == 1:
        try:
            file = alone.lock()
        except OSError as e:
            return f'vyfocus-exporter: {e}'
        if not file:
            return 0
        file.close()
    from vyfocus.exporter.cli import main as start
    return start()


if __name__ == '__main__':
    sys.exit(main())
