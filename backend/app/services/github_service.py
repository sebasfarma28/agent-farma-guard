"""
GitHub App integration service for SecureGuard.

Handles authentication (JWT + installation tokens), repository operations,
webhook verification, and pull request lifecycle. Merge is explicitly forbidden.
"""

import asyncio
import hashlib
import hmac
import os
import shutil
import time
from typing import Optional

import git
import httpx
import jwt
import structlog
from github import Auth, Github, GithubIntegration

from app.config.settings import settings
from app.core.exceptions import MergeNotAllowed, LLMError


class GitHubService:
    """Manages all GitHub App interactions for SecureGuard."""

    def __init__(self) -> None:
        self.app_id: str = settings.GITHUB_APP_ID

        with open(settings.GITHUB_APP_PRIVATE_KEY_PATH, "rb") as f:
            self.private_key: bytes = f.read()

        # Cache: installation_id -> {"token": str, "expires_at": float}
        self._token_cache: dict[int, dict] = {}

        self.logger = structlog.get_logger(service="github")

    # ------------------------------------------------------------------
    # Authentication helpers
    # ------------------------------------------------------------------

    def _generate_app_jwt(self) -> str:
        """Generate a short-lived JWT signed with the GitHub App private key."""
        now = int(time.time())
        payload = {
            "iss": self.app_id,
            "iat": now - 60,   # issued 60 s in the past to cover clock skew
            "exp": now + 600,  # valid for 10 minutes (GitHub max)
        }
        token: str = jwt.encode(payload, self.private_key, algorithm="RS256")
        return token

    async def get_installation_token(self, installation_id: int) -> str:
        """
        Return a valid installation access token.

        Uses the in-memory cache and only requests a new token when the cached
        one is within 5 minutes of expiry.
        """
        cached = self._token_cache.get(installation_id)
        if cached:
            margin = 5 * 60  # 5-minute safety margin
            if time.time() < (cached["expires_at"] - margin):
                return cached["token"]

        app_jwt = self._generate_app_jwt()
        url = f"https://api.github.com/app/installations/{installation_id}/access_tokens"
        headers = {
            "Authorization": f"Bearer {app_jwt}",
            "Accept": "application/vnd.github+json",
        }

        async with httpx.AsyncClient() as client:
            response = await client.post(url, headers=headers)
            response.raise_for_status()
            data = response.json()

        token: str = data["token"]
        # GitHub returns ISO-8601; convert to epoch for easy comparison
        from datetime import datetime, timezone
        expires_at = datetime.fromisoformat(
            data["expires_at"].replace("Z", "+00:00")
        ).timestamp()

        self._token_cache[installation_id] = {
            "token": token,
            "expires_at": expires_at,
        }
        self.logger.info(
            "installation_token_refreshed",
            installation_id=installation_id,
        )
        return token

    # ------------------------------------------------------------------
    # Repository operations
    # ------------------------------------------------------------------

    async def clone_repository(
        self,
        full_name: str,
        branch: str,
        dest_path: str,
        installation_id: int,
    ) -> str:
        """
        Shallow-clone a repository branch into dest_path.

        Strips all .git/hooks after cloning to prevent execution of
        potentially malicious hook scripts from compromised repositories.
        """
        token = await self.get_installation_token(installation_id)
        authenticated_url = (
            f"https://x-access-token:{token}@github.com/{full_name}.git"
        )

        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}

        self.logger.info(
            "cloning_repository",
            full_name=full_name,
            branch=branch,
            dest_path=dest_path,
        )

        git.Repo.clone_from(
            authenticated_url,
            dest_path,
            branch=branch,
            depth=1,
            no_single_branch=False,
            env=env,
        )

        self._strip_git_hooks(dest_path)
        return dest_path

    def _strip_git_hooks(self, repo_path: str) -> None:
        """
        Remove all hook scripts from the cloned repository.

        This is a security measure: a compromised repository could ship
        hooks that execute arbitrary code when git operations run locally.
        """
        hooks_dir = os.path.join(repo_path, ".git", "hooks")
        if not os.path.isdir(hooks_dir):
            return

        for hook_file in os.listdir(hooks_dir):
            hook_path = os.path.join(hooks_dir, hook_file)
            try:
                os.unlink(hook_path)
                self.logger.debug("hook_removed", hook=hook_file)
            except OSError as exc:
                self.logger.warning(
                    "hook_removal_failed", hook=hook_file, error=str(exc)
                )

    async def create_branch(
        self,
        repo_full_name: str,
        branch_name: str,
        base_branch: str,
        installation_id: int,
    ) -> str:
        """
        Create a new branch off base_branch and return the base commit SHA.
        """
        token = await self.get_installation_token(installation_id)
        github_client = Github(auth=Auth.Token(token))
        repo = github_client.get_repo(repo_full_name)

        base_ref = repo.get_branch(base_branch)
        base_sha: str = base_ref.commit.sha

        repo.create_git_ref(
            ref=f"refs/heads/{branch_name}",
            sha=base_sha,
        )
        self.logger.info(
            "branch_created",
            repo=repo_full_name,
            branch=branch_name,
            base_sha=base_sha,
        )
        return base_sha

    async def push_changes(
        self,
        repo_path: str,
        branch_name: str,
        commit_message: str,
        installation_id: int,
    ) -> str:
        """
        Stage all changes, commit, and push to the remote branch.

        Returns the SHA of the new commit.
        """
        from git import Actor, Repo as GitRepo

        token = await self.get_installation_token(installation_id)
        repo = GitRepo(repo_path)

        repo.git.add(A=True)
        commit = repo.index.commit(
            commit_message,
            author=Actor("SecureGuard Bot", "secureguard-bot@noreply"),
        )
        new_sha: str = commit.hexsha

        # Rebuild the remote URL with the fresh token
        origin = repo.remote("origin")
        # Extract the repository path from the existing URL
        existing_url: str = origin.url
        # Strip any existing credentials from the URL
        import re
        clean_url = re.sub(r"https://[^@]+@", "https://", existing_url)
        repo_segment = clean_url.replace("https://github.com/", "")
        authenticated_url = (
            f"https://x-access-token:{token}@github.com/{repo_segment}"
        )
        origin.set_url(authenticated_url)

        origin.push(refspec=f"{branch_name}:{branch_name}")
        self.logger.info(
            "changes_pushed",
            branch=branch_name,
            commit_sha=new_sha,
        )
        return new_sha

    # ------------------------------------------------------------------
    # Pull request operations
    # ------------------------------------------------------------------

    async def create_pull_request(
        self,
        repo_full_name: str,
        title: str,
        body: str,
        head_branch: str,
        base_branch: str,
        installation_id: int,
    ) -> dict:
        """
        Create a pull request and attach SecureGuard labels.

        IMPORTANT: This method ONLY creates the PR. It NEVER merges it.
        Merging is the exclusive responsibility of human reviewers.
        """
        token = await self.get_installation_token(installation_id)
        github_client = Github(auth=Auth.Token(token))
        repo = github_client.get_repo(repo_full_name)

        pr = repo.create_pull(
            title=title,
            body=body,
            head=head_branch,
            base=base_branch,
        )

        # Best-effort label application; labels must exist in the repo
        try:
            pr.add_to_labels("secureguard", "security-fix")
        except Exception as exc:
            self.logger.warning(
                "pr_label_failed",
                pr_number=pr.number,
                error=str(exc),
            )

        self.logger.info(
            "pull_request_created",
            repo=repo_full_name,
            pr_number=pr.number,
            pr_url=pr.html_url,
        )
        return {
            "pr_number": pr.number,
            "pr_url": pr.html_url,
            "pr_id": pr.id,
        }

    def merge_pull_request(self, *args, **kwargs) -> None:  # noqa: ANN002
        """
        Merging pull requests is NOT allowed through SecureGuard automation.

        This method exists explicitly to enforce and document the restriction.
        All merges must be performed manually by an authorised human reviewer.
        """
        raise MergeNotAllowed(
            "SecureGuard does not merge pull requests automatically. "
            "All PRs must be reviewed and merged by a human with the "
            "appropriate repository permissions."
        )

    # ------------------------------------------------------------------
    # File content
    # ------------------------------------------------------------------

    async def get_file_content(
        self,
        repo_full_name: str,
        file_path: str,
        ref: str,
        installation_id: int,
    ) -> str:
        """
        Retrieve the content of a file at a given ref.

        Returns at most 100 lines to avoid sending entire files to the LLM,
        which both reduces cost and limits the risk of data exfiltration.
        """
        token = await self.get_installation_token(installation_id)
        github_client = Github(auth=Auth.Token(token))
        repo = github_client.get_repo(repo_full_name)

        contents = repo.get_contents(file_path, ref=ref)
        # get_contents returns a ContentFile; decoded_content is bytes
        decoded: str = contents.decoded_content.decode("utf-8", errors="replace")

        lines = decoded.splitlines()
        limited = "\n".join(lines[:100])
        self.logger.debug(
            "file_content_fetched",
            repo=repo_full_name,
            path=file_path,
            total_lines=len(lines),
            returned_lines=min(len(lines), 100),
        )
        return limited

    # ------------------------------------------------------------------
    # Webhook verification
    # ------------------------------------------------------------------

    def verify_webhook_signature(self, payload: bytes, signature: str) -> bool:
        """
        Validate the GitHub webhook HMAC-SHA256 signature.

        Uses hmac.compare_digest to prevent timing-based attacks.
        Returns True only when the computed and provided signatures match.
        """
        secret = settings.GITHUB_WEBHOOK_SECRET.encode("utf-8")
        expected = (
            "sha256="
            + hmac.new(secret, payload, hashlib.sha256).hexdigest()
        )
        return hmac.compare_digest(expected, signature)
