# Gunicorn reads this file automatically (it's in the start folder).
#
# One worker process, because the inbox checker and auto-send loop run as
# background threads inside it and must only run once. Several threads, so a
# slow request (a chat reply, an upload) doesn't hold up everything else.
import os

workers = 1
worker_class = "gthread"
threads = 8
timeout = 120
graceful_timeout = 30

# Load the app inside the worker, never in the main process before the fork.
preload_app = False

# The background threads (inbox checker, auto-send, review catch-up) must start
# inside the worker, after the fork. A process copied while other threads are
# using SQLite can inherit a lock that is never released, which makes every
# new database connection in the copy hang. app.py skips its import-time start
# when this is set, and the hook below starts them in the worker instead.
os.environ["SW_START_THREADS_AFTER_FORK"] = "1"


def post_worker_init(worker):
    import app
    app.start_background_threads()
