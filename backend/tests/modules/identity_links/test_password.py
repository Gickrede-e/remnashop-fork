from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest

from app.core.config import AppConfig
from app.core.constants import API_V1
from app.core.db.uow import UnitOfWork
from app.core.enums import Role, SessionAudience
from app.core.security import create_access_token, hash_password, hash_refresh_token
from app.modules.auth.dto import CreateSessionDto
from app.modules.auth.repository import SessionRepository
from app.modules.settings.dto import UpdateCabinetAuthSettingsDto
from app.modules.settings.repository import SettingsRepository
from app.modules.users.dto import CreateUserDto, UserDto
from app.modules.users.repository import UserRepository
from tests.modules.identity_links.conftest import bearer

_SET = f"{API_V1}/users/me/password"
_SIGN_IN = f"{API_V1}/auth/password"
_ME = f"{API_V1}/users/me"
_EMAIL = "me@gmail.com"
_PASSWORD = "correct horse"


@pytest.fixture
async def password_enabled(settings_repository: SettingsRepository, uow: UnitOfWork) -> None:
    async with uow:
        await settings_repository.update_cabinet_auth_settings(
            UpdateCabinetAuthSettingsDto(password_enabled=True)
        )


async def _user(user_repository: UserRepository, **changes: Any) -> UserDto:
    return await user_repository.create(replace(CreateUserDto(name="me", email=_EMAIL), **changes))


@pytest.mark.usefixtures("password_enabled")
async def test_a_set_password_signs_the_customer_in(
    client: httpx.AsyncClient,
    user_repository: UserRepository,
    session_repository: SessionRepository,
    config: AppConfig,
) -> None:
    user = await _user(user_repository)
    headers = await bearer(user.id, session_repository, config)

    response = await client.put(_SET, json={"new_password": _PASSWORD}, headers=headers)

    assert response.status_code == 204
    signed_in = await client.post(_SIGN_IN, json={"email": _EMAIL, "password": _PASSWORD})
    assert signed_in.status_code == 200


@pytest.mark.usefixtures("password_enabled")
async def test_current_user_reports_whether_a_password_is_set(
    client: httpx.AsyncClient,
    user_repository: UserRepository,
    session_repository: SessionRepository,
    config: AppConfig,
) -> None:
    user = await _user(user_repository)
    headers = await bearer(user.id, session_repository, config)
    before = (await client.get(_ME, headers=headers)).json()["has_password"]

    await client.put(_SET, json={"new_password": _PASSWORD}, headers=headers)

    after = (await client.get(_ME, headers=headers)).json()["has_password"]
    assert (before, after) == (False, True)


@pytest.mark.usefixtures("password_enabled")
async def test_setting_a_password_ends_the_other_sessions(
    client: httpx.AsyncClient,
    user_repository: UserRepository,
    session_repository: SessionRepository,
    config: AppConfig,
) -> None:
    user = await _user(user_repository)
    headers = await bearer(user.id, session_repository, config)
    other = await session_repository.create(
        CreateSessionDto(
            user_id=user.id,
            refresh_token_hash=hash_refresh_token("another-device"),
            ip_address="127.0.0.1",
            user_agent=None,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
            audience=SessionAudience.CABINET,
        )
    )
    other_token = create_access_token(user.id, other.id, config.jwt_secret.get_secret_value())
    other_headers = {"Authorization": f"Bearer {other_token}"}

    await client.put(_SET, json={"new_password": _PASSWORD}, headers=headers)

    assert (await client.get(_ME, headers=headers)).status_code == 200
    assert (await client.get(_ME, headers=other_headers)).status_code == 401


@pytest.mark.usefixtures("password_enabled")
async def test_too_short_a_password_is_refused(
    client: httpx.AsyncClient,
    user_repository: UserRepository,
    session_repository: SessionRepository,
    config: AppConfig,
) -> None:
    user = await _user(user_repository)
    headers = await bearer(user.id, session_repository, config)

    response = await client.put(_SET, json={"new_password": "1234567"}, headers=headers)

    assert response.status_code == 422


@pytest.mark.usefixtures("password_enabled")
async def test_staff_can_not_set_a_cabinet_password(
    client: httpx.AsyncClient,
    user_repository: UserRepository,
    session_repository: SessionRepository,
    config: AppConfig,
) -> None:
    user = await _user(user_repository, login="boss", role=Role.ADMIN)
    headers = await bearer(user.id, session_repository, config)

    response = await client.put(_SET, json={"new_password": _PASSWORD}, headers=headers)

    assert (response.status_code, response.json()["code"]) == (403, "PERMISSION_DENIED")


async def test_refused_while_the_method_is_off(
    client: httpx.AsyncClient,
    user_repository: UserRepository,
    session_repository: SessionRepository,
    config: AppConfig,
) -> None:
    user = await _user(user_repository)
    headers = await bearer(user.id, session_repository, config)

    response = await client.put(_SET, json={"new_password": _PASSWORD}, headers=headers)

    assert (response.status_code, response.json()["code"]) == (400, "CABINET_PASSWORD_DISABLED")


@pytest.mark.usefixtures("password_enabled")
async def test_refused_without_a_linked_email(
    client: httpx.AsyncClient,
    user_repository: UserRepository,
    session_repository: SessionRepository,
    config: AppConfig,
) -> None:
    user = await _user(user_repository, email=None, telegram_id=7101)
    headers = await bearer(user.id, session_repository, config)

    response = await client.put(_SET, json={"new_password": _PASSWORD}, headers=headers)

    assert (response.status_code, response.json()["code"]) == (
        400,
        "CABINET_PASSWORD_EMAIL_REQUIRED",
    )


async def test_unlinking_the_email_clears_the_password(
    client: httpx.AsyncClient,
    user_repository: UserRepository,
    session_repository: SessionRepository,
    config: AppConfig,
) -> None:
    password_hash = await hash_password(_PASSWORD, config.crypt_key.get_secret_value())
    user = await _user(user_repository, telegram_id=7102, password_hash=password_hash)
    headers = await bearer(user.id, session_repository, config)

    response = await client.delete(f"{API_V1}/users/me/identities/email", headers=headers)

    assert response.status_code == 204
    fresh = await user_repository.find_by_id(user.id)
    assert fresh is not None and fresh.password_hash is None
