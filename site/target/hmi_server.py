import os

from gunicorn.app.base import BaseApplication
from gunicorn.workers.gthread import ThreadWorker

from .hmi import app


class HmiWorker(ThreadWorker):
    def handle(self, conn):
        conn.sock.settimeout(3)
        return super().handle(conn)


class HmiServer(BaseApplication):
    def load_config(self):
        for key, value in {
            "bind": "0.0.0.0:443", "workers": 1, "threads": 4,
            "worker_class": HmiWorker,
            "certfile": "/secrets/server.pem", "keyfile": "/secrets/server.key",
            "accesslog": "-", "errorlog": "-", "forwarded_allow_ips": "",
        }.items():
            self.cfg.set(key, value)

    def load(self):
        return app


if __name__ == "__main__":
    HmiServer().run()
