"""Loopback-to-Unix relay inside a network-none scanner container."""
import select
import socket
import socketserver
import threading
import time

SOCKET = "/run/onus-proxy/http.sock"


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
            upstream.settimeout(5)
            upstream.connect(SOCKET)
            self.request.settimeout(5)
            sockets = (self.request, upstream)
            deadline, transferred = time.monotonic()+30, 0
            while time.monotonic() < deadline:
                ready, _, _ = select.select(sockets, [], [], .25)
                for source in ready:
                    block = source.recv(8192)
                    if not block:
                        return
                    transferred += len(block)
                    if transferred > 2*1024*1024:
                        return
                    (upstream if source is self.request else self.request).sendall(block)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    def __init__(self, *args):
        self.slots = threading.BoundedSemaphore(4)
        super().__init__(*args)
    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise
    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()
    def handle_error(self, request, address):
        pass


def start():
    server = Server(("127.0.0.1", 8080), Relay)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
