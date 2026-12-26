"""Start Fortify on this computer only: python run.py"""

import os

from fortify import create_app

app = create_app()

if __name__ == "__main__":
    # 127.0.0.1 means other computers on the network cannot connect.
    # Port 5000 is avoided because macOS often uses it for AirPlay.
    app.run(host="127.0.0.1", port=int(os.environ.get("FORTIFY_PORT", "5050")))
