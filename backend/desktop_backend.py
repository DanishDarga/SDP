import os

import uvicorn

from app.main import app


if __name__ == "__main__":
    uvicorn.run(
        app,
        host=os.getenv("SIEM_HOST", "0.0.0.0"),
        port=int(os.getenv("SIEM_PORT", "8001")),
        log_level="info",
    )
