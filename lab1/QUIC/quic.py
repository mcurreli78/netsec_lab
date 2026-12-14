import asyncio
import hashlib
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated

#HTTP/1.1 over TLS request handler
class TCPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Alt-Svc", 'h3=":4433"')
            self.end_headers()
        elif self.path == "/proto":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"HTTP/1.1")

#starting the fallback HTTP/1.1 over TLS server on TCP port 4433
def run_tcp_server():
    httpd = HTTPServer(("0.0.0.0", 4433), TCPHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("server.crt", "server.key")
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()

#QUIC/HTTP/3 connection protocol handler
class Http3ServerProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = None
        self._bodies = {}
        self._req_meta = {}

    #handling incoming QUIC events and fowarding them to the HTTP/3 application layer
    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self._http = H3Connection(self._quic)

        if self._http is not None:
            for http_event in self._http.handle_event(event):
                self.handle_h3_event(http_event)

    #handling HTTP/3 application-layer events
    def handle_h3_event(self, event):

        #handling incoming header frames
        if isinstance(event, HeadersReceived):
            headers = {k.lower(): v for k, v in event.headers}
            method = headers.get(b":method", b"").decode()
            path = headers.get(b":path", b"/").decode()
            sid = event.stream_id

            #expecting a request body for POST requests, responding immediately otherwise
            if method == "POST":
                self._req_meta[sid] = (method, path)
                self._bodies[sid] = bytearray()
                if event.stream_ended:
                    payload = bytes(self._bodies.pop(sid))
                    self._respond(sid, method, path, payload)
                    self._req_meta.pop(sid, None)
            else:
                self._respond(sid, method, path, b"")

        #handling incoming body data frames
        elif isinstance(event, DataReceived):

            sid = event.stream_id
            #ignoring data frames for non-POST requests
            if sid not in self._bodies:
                return

            #appending incoming bytes to the buffer for the specific stream
            self._bodies[sid].extend(event.data)

            #checking if the current frame marks the end of the stream
            if event.stream_ended:
                #extracting method, path and assembled payload
                method, path = self._req_meta.pop(sid, ("", "/"))
                payload = bytes(self._bodies.pop(sid))
                self._respond(sid, method, path, payload)

    #building and sending response to the client
    def _respond(self, stream_id, method, path, body):
        if method == "GET" and path == "/":
            payload = b" "
        elif method == "GET" and path == "/proto":
            payload = b"HTTP/3"
        elif method == "POST" and path == "/hash":
            payload = hashlib.sha256(body).hexdigest().encode()
        else:
            payload = b"ok\n"

        headers = [
            (b":status", b"200"),
            (b"content-type", b"text/plain"),
        ]

        #sending response headers and payload over the QUIC transport layer
        self._http.send_headers(stream_id, headers)
        self._http.send_data(stream_id, payload, end_stream=True)


async def main():
    #configuring and starting the HTTP/3 server
    config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    config.load_cert_chain("server.crt", "server.key")

    #starting the QUIC server over UDP
    await serve(
        host="0.0.0.0",
        port=4433,
        configuration=config,
        create_protocol=Http3ServerProtocol,
    )
    await asyncio.Future()


if __name__ == "__main__":
    #starting the HTTP/1.1 over TLS server in a background daemon thread
    threading.Thread(target=run_tcp_server, daemon=True).start()
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass