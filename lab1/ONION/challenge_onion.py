import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

#shared variable storing the latest token received
last_token = b""

#HTTP request handler for the Tor hidden service
class OnionHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.end_headers()

        elif self.path == "/claim":
            with threading.Lock():
                token = last_token
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(token)))
            self.end_headers()
            self.wfile.write(token)

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        global last_token
        if self.path == "/claim":
            #reading the request body and updating the stored token
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            with threading.Lock():
                last_token = body
            self.send_response(200)
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


if __name__ == "__main__":
    #starting the multi-threaded HTTP server on port 8090
    server = ThreadingHTTPServer(("0.0.0.0", 8090), OnionHandler)
    server.serve_forever()