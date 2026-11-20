"""Dedicated, mutually authenticated audit listener; never accepts control APIs."""
import ssl
from wsgiref.simple_server import WSGIRequestHandler, make_server

from .hmi import app


class VerifiedHandler(WSGIRequestHandler):
    def get_environ(self):
        environ = super().get_environ()
        environ["wsgi.url_scheme"] = "https"
        environ["HTTPS"] = "on"
        # The socket handshake requires a certificate issued by the dedicated collector CA.
        environ["SSL_CLIENT_VERIFY"] = "SUCCESS" if self.connection.getpeercert() else "NONE"
        return environ


def audit_only(environ, start_response):
    if environ["PATH_INFO"] != "/audit" or environ["REQUEST_METHOD"] != "GET":
        start_response("403 Forbidden", [("Content-Type", "text/plain")])
        return [b"Audit listener does not expose control operations"]
    return app(environ, start_response)


def main():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/secrets/server.pem", "/secrets/server.key")
    context.load_verify_locations("/secrets/ca.pem")
    context.verify_mode = ssl.CERT_REQUIRED
    server = make_server("0.0.0.0", 8443, audit_only, handler_class=VerifiedHandler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
