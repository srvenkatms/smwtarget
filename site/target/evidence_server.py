"""Dedicated cloud listener; raw TLS or explicitly isolated ACA HTTP ingress."""
import os
from .evidence_api import from_environment


def server_options(environ):
    mode = environ.get("EVIDENCE_HOSTING_MODE", "direct-tls")
    if mode not in ("direct-tls", "container-apps"):
        raise ValueError("Unknown evidence hosting mode")
    options = {
        "bind": "0.0.0.0:8080" if mode == "container-apps" else "0.0.0.0:8443",
        "workers": 1 if mode == "container-apps" else 2, "threads": 2, "timeout": 100,
        "forwarded_allow_ips": "", "secure_scheme_headers": {},
        "accesslog": None, "errorlog": "-", "limit_request_line": 2048,
    }
    if mode == "direct-tls":
        options.update(certfile=environ["EVIDENCE_TLS_CERT"], keyfile=environ["EVIDENCE_TLS_KEY"])
    return options


def run():
    from gunicorn.app.base import BaseApplication

    class Server(BaseApplication):
        def load_config(self):
            for key, value in server_options(os.environ).items():
                self.cfg.set(key, value)
            self.cfg.set("post_worker_init", self.start_monitoring)
            self.cfg.set("worker_exit", self.stop_monitoring)

        @staticmethod
        def start_monitoring(worker):
            for key in ("MONITORING_RUNTIME", "CYBER_IMPACT_RUNTIME"):
                runtime = worker.wsgi.config.get(key)
                if runtime is not None:
                    runtime.start()
            sync = worker.wsgi.config.get("UTILITY_SYNC_SERVICES")
            if sync is not None:
                sync["monitoring"].start()

        @staticmethod
        def stop_monitoring(server, worker):
            app = getattr(worker, "wsgi", None)
            for key in ("MONITORING_RUNTIME", "CYBER_IMPACT_RUNTIME"):
                runtime = app.config.get(key) if app is not None else None
                if runtime is not None:
                    runtime.stop()
            sync = app.config.get("UTILITY_SYNC_SERVICES") if app is not None else None
            if sync is not None:
                sync["monitoring"].stop()

        def load(self):
            return from_environment()

    Server().run()


if __name__ == "__main__":
    run()
