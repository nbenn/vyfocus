"""Only one exporter at a time. The task scheduler starts it every minute, and nearly always one is running already.
Few imports, so that finding this out costs little.
"""
import fcntl
import os
import time

LOCK = '/run/vyfocus-exporter.lock'
MISSED = 200  # seconds


def lock(path=LOCK):
    """-> an open file, to keep as long as this runs. None if another one has it, which then knows that it is still wanted"""
    file = open(path, 'a', encoding='utf-8')  # pylint: disable=consider-using-with
    os.utime(path)
    try:
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        file.close()
        return None
    return file


def wanted(path=LOCK):
    """Does the task scheduler still try to start it?"""
    return abs(time.time() - os.stat(path).st_mtime) < MISSED
