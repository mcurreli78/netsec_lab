import json
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer



post_messages = {}
id = 1


class testHTTPServer_RequestHandler(BaseHTTPRequestHandler):

    def do_GET(self):

        if self.path == "/":
            self.send_response(200)
            self.end_headers()


        elif self.path.startswith("/echo?msg="):

            #extracting the query string from the URL
            query_var = urllib.parse.urlparse(self.path).query
            #parsing the query string into a dictionary
            parsed_query = urllib.parse.parse_qs(query_var)

            if "msg" in parsed_query:
                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()

                value = parsed_query["msg"][0]
                dictionar_query = {"msg": value}
                json_string = json.dumps(dictionar_query)

                #writing the JSON payload to the socket's output stream
                self.wfile.write(bytes(json_string, "utf-8"))

        elif self.path.startswith("/notes/"):
            if len(self.path) > 7:

                #trying to convert the ID to an integer, if it fails, handle it in the except block
                try:
                    id_sent = int(self.path[7:])

                    #checking if the ID exists in the dictionary keys
                    if id_sent in post_messages:
                        self.send_response(200)
                        self.send_header("Content-type", "application/json")
                        self.end_headers()
                        message = {}
                        message["id"] = int(id_sent)
                        message["text"] = post_messages[id_sent]
                        message = json.dumps(message)

                        self.wfile.write(bytes(message, "utf-8"))
                    else:
                        self.send_response(404)
                        self.end_headers()

                except ValueError:
                    self.send_response(404)
                    self.end_headers()

        else:
            self.send_response(404)
            self.end_headers()
        return

    def do_POST(self):
        global id

        if self.path == "/notes":
            if self.headers.get("Content-type") == "application/json":

                #getting the content length to know how many bytes to read from the socket's input stream
                content_length = int(self.headers["Content-Length"])

                #reading the bytes from the socket's input stream and decoding them
                string = self.rfile.read(content_length).decode("utf-8")

                #trying to parse the request body string into JSON format
                try:
                    json_value = json.loads(string)

                    if "text" in json_value and isinstance(json_value["text"], str):


                        self.send_response(201)

                        self.send_header("Content-type", "application/json")
                        self.end_headers()

                        message = {}
                        message["id"] = id
                        message = json.dumps(message)

                        self.wfile.write(bytes(message, "utf-8"))

                        post_messages[id] = json_value["text"]
                        id += 1


                    else:
                        self.send_response(400)
                        self.end_headers()

                except json.JSONDecodeError:
                    self.send_response(400)
                    self.end_headers()


            else:
                self.send_response(415)
                self.end_headers()

    def do_PUT(self):
        if self.path.startswith("/notes"):
            self.send_response(405)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


    def do_DELETE(self):
        if self.path.startswith("/notes/"):

            #trying to convert the ID to an integer
            try:
                id_sent = int(self.path[7:])
                if id_sent in post_messages:
                    self.send_response(204)
                    del post_messages[id_sent]
                    self.send_header('Content-type', 'application/json')
                    self.end_headers()

                else:
                    self.send_response(404)
                    self.end_headers()

            except ValueError:
                self.send_response(404)
                self.end_headers()

        else:
            self.send_response(404)
            self.end_headers()


def run():
    print('Avvio del server...')
    server_address = ('0.0.0.0', 8080)

    #creating the http server using a custom handler class that inherits from BaseHTTPRequestHandler
    httpd = HTTPServer(server_address, testHTTPServer_RequestHandler)
    print('Server in esecuzione...')
    httpd.serve_forever()

run()