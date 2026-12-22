"""The standard library's threading HTTP server, without its name lookup at start-up."""

from __future__ import annotations

from http.server import ThreadingHTTPServer
from socketserver import TCPServer


class LocalServer(ThreadingHTTPServer):
    def server_bind(self) -> None:
        # HTTPServer looks up the host's full name here, which nothing uses. On some Macs that takes half a minute.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]
