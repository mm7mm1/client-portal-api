"""Runtime configuration read from environment variables."""

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Symmetric (HS*) and "none" algorithms are never accepted: the API only holds public keys.
ASYMMETRIC_ALGORITHMS = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore", frozen=True)

    database_url: SecretStr

    # The issuer is the public URL that appears in the `iss` claim (what the browser sees).
    # The JWKS URL may differ: inside Docker Compose the API reaches Keycloak by service name.
    oidc_issuer: str
    oidc_jwks_url: str
    oidc_audience: str = "client-portal-api"
    oidc_algorithms: str = "RS256"
    oidc_swagger_client_id: str = "client-portal-swagger"
    oidc_authorization_url: str | None = None
    oidc_token_url: str | None = None

    jwks_cache_ttl_seconds: int = Field(default=600, ge=1)
    jwks_min_refresh_interval_seconds: int = Field(default=30, ge=0)
    jwks_timeout_seconds: float = Field(default=5.0, gt=0)
    jwt_leeway_seconds: int = Field(default=30, ge=0, le=300)

    log_level: str = "INFO"

    @field_validator("oidc_algorithms")
    @classmethod
    def _only_asymmetric(cls, value: str) -> str:
        algorithms = [item.strip() for item in value.split(",") if item.strip()]
        if not algorithms:
            raise ValueError("at least one signing algorithm is required")
        rejected = sorted(set(algorithms) - ASYMMETRIC_ALGORITHMS)
        if rejected:
            raise ValueError(f"unsupported signing algorithms: {', '.join(rejected)}")
        return ",".join(algorithms)

    @property
    def allowed_algorithms(self) -> list[str]:
        return self.oidc_algorithms.split(",")

    @property
    def authorization_url(self) -> str:
        return self.oidc_authorization_url or f"{self.oidc_issuer}/protocol/openid-connect/auth"

    @property
    def token_url(self) -> str:
        return self.oidc_token_url or f"{self.oidc_issuer}/protocol/openid-connect/token"
