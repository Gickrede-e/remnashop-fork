from typing import Optional

from redis.asyncio import Redis

from app.core.config import AppConfig
from app.core.db.uow import UnitOfWork
from app.core.enums import Locale
from app.core.error_codes import ErrorCode
from app.core.exceptions import AuthenticationError
from app.core.security import DUMMY_PASSWORD_HASH, verify_password
from app.modules.auth import IssuedSession
from app.modules.cabinet_auth.captcha import verify_captcha
from app.modules.cabinet_auth.email_codes import email_key, release_attempt, reserve_attempt
from app.modules.cabinet_auth.sign_in import CabinetSignIn
from app.modules.settings import SettingsRepository
from app.modules.users import CabinetSignInMethod, UserDto, UserRepository


class PasswordSignInUseCase:
    def __init__(
        self,
        settings_repository: SettingsRepository,
        user_repository: UserRepository,
        redis: Redis,
        config: AppConfig,
        sign_in: CabinetSignIn,
        uow: UnitOfWork,
    ) -> None:
        self._settings_repository = settings_repository
        self._user_repository = user_repository
        self._redis = redis
        self._config = config
        self._sign_in = sign_in
        self._uow = uow

    async def execute(
        self,
        email: str,
        password: str,
        client_ip: str,
        user_agent: Optional[str],
        legal_locale: Optional[Locale] = None,
        captcha_token: Optional[str] = None,
    ) -> tuple[UserDto, IssuedSession]:
        async with self._uow:
            cabinet = await self._settings_repository.get_cabinet_auth_settings()
            user = await self._user_repository.find_by_email(email)
        if not cabinet.password_enabled:
            raise AuthenticationError(
                "Password sign-in is disabled", code=ErrorCode.CABINET_PASSWORD_DISABLED
            )
        await verify_captcha(cabinet, captcha_token, client_ip, self._config.cabinet.domain)

        # staff are refused: a dashboard password must not be guessable from the cabinet
        stored_hash = user.password_hash if user is not None and not user.is_privileged else None
        # counted before the check, so parallel guesses can't all pass; the mailbox's
        # daily budget of failures, separate from the email code's
        budget = f"password:{email_key(email)}"
        in_budget = await reserve_attempt(self._redis, budget)
        # runs for every request, so the response time doesn't tell which emails have a password
        is_valid = await verify_password(
            password,
            stored_hash or DUMMY_PASSWORD_HASH,
            self._config.crypt_key.get_secret_value(),
        )
        # one error for an unknown email, no password, a wrong one and a spent budget
        if user is None or stored_hash is None or not is_valid or not in_budget:
            raise AuthenticationError(
                "Invalid email or password", code=ErrorCode.INVALID_CREDENTIALS
            )
        await release_attempt(self._redis, budget)
        return await self._sign_in.issue_for(
            user, client_ip, user_agent, CabinetSignInMethod.PASSWORD, legal_locale=legal_locale
        )
