"""
Secrets management service for SecureGuard.

Implements the Strategy pattern: the backend is selected at startup based on
environment configuration.

Supported backends:
- HashiCorp Vault (KV v2)  — when VAULT_ADDR and VAULT_TOKEN are set
- Environment variables    — fallback / development default

IMPORTANT: This service reads and stores secrets. It NEVER rotates them
automatically. Rotation instructions are returned to the caller so that
a human or an audited pipeline can perform the rotation out-of-band.
"""

import os
from typing import Optional

import structlog

from app.config.settings import settings


class SecretsManagerService:
    """
    Unified secrets access layer with Vault or environment-variable backends.
    """

    def __init__(self) -> None:
        self.logger = structlog.get_logger(service="secrets_manager")

        # Choose backend based on presence of Vault configuration
        use_vault = bool(
            getattr(settings, "VAULT_ADDR", None)
            and getattr(settings, "VAULT_TOKEN", None)
        )
        self.backend: str = "vault" if use_vault else "env"

        self._vault_client = None
        if self.backend == "vault":
            self._init_vault_client()

        self.logger.info("secrets_manager_initialized", backend=self.backend)

    def _init_vault_client(self) -> None:
        """Initialise the hvac client. Called only when Vault is selected."""
        try:
            import hvac  # type: ignore[import]

            self._vault_client = hvac.Client(
                url=settings.VAULT_ADDR,
                token=settings.VAULT_TOKEN,
            )
            if not self._vault_client.is_authenticated():
                self.logger.error(
                    "vault_authentication_failed",
                    vault_addr=settings.VAULT_ADDR,
                )
                raise RuntimeError(
                    "Cannot authenticate with HashiCorp Vault. "
                    "Check VAULT_ADDR and VAULT_TOKEN."
                )
            self.logger.info(
                "vault_client_ready",
                vault_addr=settings.VAULT_ADDR,
            )
        except ImportError:
            self.logger.error(
                "hvac_not_installed",
                hint="pip install hvac to use the Vault backend",
            )
            raise

    # ------------------------------------------------------------------
    # Core operations
    # ------------------------------------------------------------------

    async def get_secret(self, key: str) -> Optional[str]:
        """
        Retrieve a secret by key.

        The value is NEVER logged — only the key name appears in logs.
        """
        self.logger.info("secret_get", key=key, backend=self.backend)

        if self.backend == "vault":
            return self._vault_get(key)
        return os.environ.get(key)

    async def store_secret(self, key: str, value: str) -> bool:
        """
        Store a secret under the given key.

        The value is NEVER logged.
        Returns True on success, False on failure.
        """
        self.logger.info("secret_store", key=key, backend=self.backend)

        if self.backend == "vault":
            return self._vault_store(key, value)

        # env backend: write into the current process environment only
        # (useful for testing; in production use Vault)
        os.environ[key] = value
        self.logger.info("secret_stored_in_env", key=key)
        return True

    # ------------------------------------------------------------------
    # Rotation guidance
    # ------------------------------------------------------------------

    async def rotation_instructions(
        self,
        secret_type: str,
        file_path: str,
    ) -> dict:
        """
        Return human-readable rotation instructions for the given secret type.

        IMPORTANT: This method ONLY returns instructions. It NEVER revokes,
        regenerates, or modifies any credential automatically.
        """
        instructions_map: dict[str, str] = {
            "github_token": (
                "Go to GitHub > Settings > Developer settings > "
                "Personal access tokens. Locate the token associated with "
                "this finding, click Revoke, then generate a new token with "
                "the minimum required scopes and update the secret store."
            ),
            "aws_access_key": (
                "Go to AWS Console > IAM > Security credentials. "
                "Find the access key, click Deactivate, verify no services "
                "break, then click Delete. Create a new access key, download "
                "the credentials, and update the secret store."
            ),
            "openai_api_key": (
                "Go to platform.openai.com > API Keys. Locate the key "
                "associated with this finding, click Revoke, then create a "
                "new key and update the secret store."
            ),
        }

        instruction_text = instructions_map.get(
            secret_type,
            (
                "Revoke the secret in the provider's management console or "
                "dashboard. Generate a replacement credential, update the "
                "secret store, and verify that all dependent services are "
                "functioning before closing this finding."
            ),
        )

        result = {
            "secret_type": secret_type,
            "file_path": file_path,
            "rotation_required": True,
            "automated_rotation": False,
            "instructions": instruction_text,
            "note": (
                "SecureGuard does not rotate secrets automatically. "
                "Follow the instructions above and confirm rotation manually."
            ),
        }

        self.logger.info(
            "rotation_instructions_returned",
            secret_type=secret_type,
            file_path=file_path,
        )
        return result

    # ------------------------------------------------------------------
    # Vault backend helpers (sync wrappers — hvac is synchronous)
    # ------------------------------------------------------------------

    def _vault_get(self, key: str) -> Optional[str]:
        """Fetch a secret from Vault KV v2 at path secureguard/{key}."""
        try:
            secret = self._vault_client.secrets.kv.v2.read_secret_version(
                path=f"secureguard/{key}",
                raise_on_deleted_version=True,
            )
            return secret["data"]["data"].get("value")
        except Exception as exc:
            self.logger.error(
                "vault_get_failed",
                key=key,
                error=str(exc),
            )
            return None

    def _vault_store(self, key: str, value: str) -> bool:
        """Write a secret to Vault KV v2 at path secureguard/{key}."""
        try:
            self._vault_client.secrets.kv.v2.create_or_update_secret(
                path=f"secureguard/{key}",
                secret={"value": value},
            )
            self.logger.info("secret_stored_in_vault", key=key)
            return True
        except Exception as exc:
            self.logger.error(
                "vault_store_failed",
                key=key,
                error=str(exc),
            )
            return False
