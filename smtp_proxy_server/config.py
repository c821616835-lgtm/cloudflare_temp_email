import logging
from pydantic_settings import BaseSettings

logging.basicConfig(
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
)

_logger = logging.getLogger(__name__)
_logger.setLevel(logging.INFO)


class Settings(BaseSettings):
    proxy_url: str = "http://localhost:8787"
    port: int = 8025
    imap_port: int = 11143
    basic_password: str = ""
    # PEM certificate chain and private key. Mailbox credentials are only
    # accepted over TLS, so SMTP AUTH and IMAP LOGIN are refused without them.
    tls_cert_file: str = ""
    tls_key_file: str = ""

    def tls_enabled(self) -> bool:
        return bool(self.tls_cert_file and self.tls_key_file)

    class Config:
        env_file = ".env"


settings = Settings()
