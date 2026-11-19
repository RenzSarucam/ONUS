import signal
import socket
import threading
import time
import pytest
from tasks.transport_deadline import transport_deadline

pytestmark=pytest.mark.skipif(not hasattr(signal,"setitimer"),reason="Linux scanner deadline integration")


def test_trickling_stream_cannot_extend_deadline():
    reader,writer=socket.socketpair()
    def trickle():
        try:
            for _ in range(25):
                writer.sendall(b"x")
                time.sleep(.02)
        except OSError:
            pass
        finally:
            writer.close()
    thread=threading.Thread(target=trickle)
    thread.start()
    before=signal.getsignal(signal.SIGALRM)
    started=time.monotonic()
    try:
        with reader,reader.makefile("rb") as stream,pytest.raises(TimeoutError):
            with transport_deadline(.08):
                stream.read(8192)
    finally:
        thread.join(timeout=1)
    assert time.monotonic()-started < .4
    assert signal.getsignal(signal.SIGALRM)==before
    assert signal.getitimer(signal.ITIMER_REAL)==(0.0,0.0)
