"""Process-level settings. Only what the app needs to boot comes from the environment;
everything else lives in the database and is edited from the UI."""
import os, pathlib, secrets, logging

log = logging.getLogger("node")
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://node:node@localhost:5432/node")
PORT = int(os.getenv("PORT", "8989"))
DATA_DIR = pathlib.Path(os.getenv("DATA_DIR", "./data"))
ADMIN_USER = os.getenv("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() in ("1", "true", "yes")


def secret_key() -> str:
    """SECRET_KEY from the environment, otherwise a key generated once and kept in DATA_DIR."""
    if os.getenv("SECRET_KEY"):
        k = os.environ["SECRET_KEY"]
        if len(k) < 32:
            log.warning("SECRET_KEY is shorter than 32 characters; it protects every stored credential. Use a long random value (python -c \"import secrets;print(secrets.token_urlsafe(48))\").")
        return k
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    f = DATA_DIR / "secret.key"
    if not f.exists():
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never world-readable, not even for a moment
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_urlsafe(48))
    return f.read_text().strip()
SYSLOG_PORT = int(os.getenv("SYSLOG_PORT", "5514"))  # inside the container; docker-compose publishes it as 514
TRAP_PORT = int(os.getenv("TRAP_PORT", "5162"))  # published as 162
FLOW_PORTS = [int(p) for p in os.getenv("FLOW_PORTS", "2055,4739").split(",") if p.strip()]  # NetFlow v5/v9, IPFIX
