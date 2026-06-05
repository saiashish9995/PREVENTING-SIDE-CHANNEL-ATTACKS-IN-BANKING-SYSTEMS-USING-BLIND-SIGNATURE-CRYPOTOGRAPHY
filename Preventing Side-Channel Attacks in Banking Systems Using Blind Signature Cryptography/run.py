from __future__ import annotations

import os
import socket

from dotenv import load_dotenv

from app import create_app


load_dotenv()
app = create_app()


def find_available_port(host: str, preferred_port: int, attempts: int = 50) -> int:
    for candidate in range(preferred_port, preferred_port + attempts):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((host, candidate))
            except OSError:
                continue
            return candidate
    raise RuntimeError(
        f"No free port found between {preferred_port} and {preferred_port + attempts - 1}."
    )


if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    preferred_port = int(os.getenv("PORT", "58473"))
    port = find_available_port(host, preferred_port)
    debug = os.getenv("FLASK_DEBUG", "0") == "1"
    print(f"CipherBank Shield running at http://{host}:{port}")
    app.run(host=host, port=port, debug=debug, use_reloader=False)
