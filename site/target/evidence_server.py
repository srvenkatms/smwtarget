"""Dedicated TLS listener; deploy only on a reviewed cloud host, never the HMI."""
import os
from gunicorn.app.base import BaseApplication
from .evidence_api import from_environment


class Server(BaseApplication):
    def load_config(self):
        for key, value in {
            "bind": "0.0.0.0:8443", "workers": 2, "threads": 2, "timeout": 100,
            "certfile": os.environ["EVIDENCE_TLS_CERT"], "keyfile": os.environ["EVIDENCE_TLS_KEY"],
            "forwarded_allow_ips": "", "secure_scheme_headers": {},
            "accesslog": None, "errorlog": "-", "limit_request_line": 2048,
        }.items():
            self.cfg.set(key, value)

    def load(self):
        return from_environment()


if __name__ == "__main__":
    Server().run()
