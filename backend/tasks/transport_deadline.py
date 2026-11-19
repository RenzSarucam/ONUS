"""Whole-operation deadlines for Linux prefork scanner workers."""
from contextlib import contextmanager
import signal
import threading


@contextmanager
def transport_deadline(seconds):
    if not hasattr(signal, "setitimer") or threading.current_thread() is not threading.main_thread():
        raise PermissionError("A Linux main-thread scanner worker is required")
    prior = signal.getitimer(signal.ITIMER_REAL)
    if prior[0] > 0:
        raise PermissionError("Conflicting worker alarm")
    previous = signal.getsignal(signal.SIGALRM)
    def expired(signum, frame):
        raise TimeoutError("Scanner transport deadline exceeded")
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
