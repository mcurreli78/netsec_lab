import http.server
import json
import ssl
import secrets
import threading

sessions = {}
cookies = {}

#instantiating and configuring a TLS cryptographic context
def get_ssl_context(certfile, keyfile):
    context = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
    context.load_cert_chain(certfile, keyfile)
    context.set_ciphers("@SECLEVEL=1:ALL")
    return context

#mTLS server request handler
class MTLSHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/whoami":

            #extracting the Common Name
            cert = self.connection.getpeercert()

            for k in cert.get("subject", ()):
                if k[0][0] == "commonName":
                    message = k[0][1]

            self.send_response(200)
            self.send_header('Content-type', 'text/plain')
            self.end_headers()

            self.wfile.write(bytes(message, "utf-8"))

#TLS server request handler
class MyHandler(http.server.BaseHTTPRequestHandler):
    global sessions

    def do_POST(self):
        if self.path == "/login":
            content_length = int(self.headers["Content-Length"])
            string = self.rfile.read(content_length).decode("utf-8")

            try:
                json_value = json.loads(string)

                if json_value["user"] and json_value["password"] == "netsec":

                    token = secrets.token_hex(16)
                    sessions[token] = json_value["user"]
                    self.send_response(200)
                    self.send_header("Set-Cookie", f"session={token}; Secure; HttpOnly")
                    self.end_headers()
                else:
                    self.send_response(401)
                    self.end_headers()
            except:
                self.send_response(401)
                self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.end_headers()
        elif self.path == "/me":
            if self.headers.get("Cookie"):

                session = self.headers.get("Cookie")[8:]

                try:
                    if session in sessions:
                        self.send_response(200)
                        self.send_header("Content-type", "application/json")
                        self.end_headers()

                        message = {}
                        message["user"] = sessions[session]
                        message = json.dumps(message)
                        self.wfile.write(bytes(message, "utf-8"))

                    else:
                        self.send_response(401)
                        self.end_headers()
                except:
                    self.send_response(401)
                    self.end_headers()

            else:
                self.send_response(401)
                self.end_headers()

server_address = ("0.0.0.0", 8443)
server_address2 = ("0.0.0.0", 8444)

#creating server instances
httpd_8443 = http.server.HTTPServer(server_address, MyHandler)
httpd_8444 = http.server.HTTPServer(server_address2, MTLSHandler)

#creating SSL/TLS contexts
context = get_ssl_context("server.crt", "server.key")
mtls_context = get_ssl_context("server.crt", "server.key")

#enabling client certificate verification
mtls_context.verify_mode = ssl.CERT_REQUIRED
mtls_context.load_verify_locations("ca.crt")

httpd_8443.socket = context.wrap_socket(httpd_8443.socket, server_side=True)
httpd_8444.socket = mtls_context.wrap_socket(httpd_8444.socket, server_side=True)

#starting the mTLS server in the background
t = threading.Thread(target=httpd_8444.serve_forever, daemon=True)
t.start()

#starting the HTTPS server in the main thread
httpd_8443.serve_forever()