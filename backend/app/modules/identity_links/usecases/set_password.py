from loguru import logger

from app.core.config import AppConfig
from app.core.db.uow import UnitOfWork
from app.core.error_codes import ErrorCode
from app.core.exceptions import NotFoundError, ValidationError
from app.core.ports import EventPublisher
from app.core.security import hash_password
from app.modules.settings import SettingsRepository
from app.modules.users import (
    PasswordChangedEvent,
    SessionRevoker,
    UpdateUserDto,
    UserDto,
    UserRepository,
)


class SetPasswordUseCase:
    """Sets or replaces a customer's cabinet password. The current one is not asked:
    a forgotten password is replaced after signing in another way, and the session
    can already link a new sign-in method."""

    def __init__(
        self,
        settings_repository: SettingsRepository,
        user_repository: UserRepository,
        session_revoker: SessionRevoker,
        event_publisher: EventPublisher,
        config: AppConfig,
        uow: UnitOfWork,
    ) -> None:
        self._settings_repository = settings_repository
        self._user_repository = user_repository
        self._session_revoker = session_revoker
        self._event_publisher = event_publisher
        self._config = config
        self._uow = uow

    async def execute(
        self, user: UserDto, new_password: str, current_session_id: int, client_ip: str
    ) -> None:
        async with self._uow:
            cabinet = await self._settings_repository.get_cabinet_auth_settings()
        if not cabinet.password_enabled:
            raise ValidationError(
                "Password sign-in is disabled", code=ErrorCode.CABINET_PASSWORD_DISABLED
            )
        password_hash = await hash_password(new_password, self._config.crypt_key.get_secret_value())
        async with self._uow:
            # the row lock: an email unlink running alongside can't leave a password behind
            fresh = await self._user_repository.find_live_for_update(user.id)
            if fresh is None:
                raise NotFoundError("User not found", code=ErrorCode.USER_NOT_FOUND)
            if fresh.email is None:
                raise ValidationError(
                    "A password needs a linked email",
                    code=ErrorCode.CABINET_PASSWORD_EMAIL_REQUIRED,
                )
            await self._user_repository.update_fields(
                fresh.id, UpdateUserDto(password_hash=password_hash)
            )
            # a password change may mean a compromise, so every other session ends now
            await self._session_revoker.revoke_all_by_user(
                fresh.id, keep_session_id=current_session_id
            )
            await self._event_publisher.publish(
                PasswordChangedEvent(user=fresh, ip_address=client_ip)
            )
        logger.info(f"{fresh.log} Set a cabinet password")
