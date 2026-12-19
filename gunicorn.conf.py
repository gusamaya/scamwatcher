# Gunicorn reads this file automatically (it's in the start folder).
#
# One worker process, because the inbox checker and auto-send loop run as
# background threads inside it and must only run once. Several threads, so a
# slow request (a chat reply, an upload) doesn't hold up everything else.
workers = 1
worker_class = "gthread"
threads = 8
timeout = 120
graceful_timeout = 30
