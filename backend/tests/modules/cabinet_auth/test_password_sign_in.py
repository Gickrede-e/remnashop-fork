from dataclasses import replace
from typing import Any

import httpx
import pytest
from redis.asyncio import Redis

from app.core.config import AppConfig
from app.core.constants import API_V1, REDIS_KEY_PREFIX
from app.core.db.uow import UnitOfWork
from app.core.enums import Role, SessionAudience
from app.core.security import hash_password
from app.modules.auth.session_cookies import SESSION_COOKIES
from app.modules.cabinet_auth.email_codes import email_key
from app.modules.settings.dto import UpdateCabinetAuthSettingsDto
from app.modules.settings.repository import SettingsRepository
from app.modules.users.dto import CreateUserDto
from app.modules.users.repository import UserRepository

_URL = f"{API_V1}/auth/password"
_EMAIL = "ann@mail.ru"
_PASSWORD = "correct horse"


@pytest.fixture(autouse=True)
async def _password_enabled(settings_repository: SettingsRepository, uow: UnitOfWork) -> None:
    async with uow:
        await settings_repository.update_cabinet_auth_settings(
            UpdateCabinetAuthSettingsDto(password_enabled=True)
        )


async def _create_user(
    user_repository: UserRepository, config: AppConfig, uow: UnitOfWork, **changes: Any
) -> None:
    password_hash = await hash_password(_PASSWORD, config.crypt_key.get_secret_value())
    user = CreateUserDto(name="Ann", email=_EMAIL, password_hash=password_hash)
    async with uow:
        await user_repository.create(replace(user, **changes))


async def _sign_in(client: httpx.AsyncClient, email: str, password: str) -> httpx.Response:
    return await client.post(_URL, json={"email": email, "password": password})


async def test_signs_in_with_email_and_password(
    client: httpx.AsyncClient, user_repository: UserRepository, config: AppConfig, uow: UnitOfWork
) -> None:
    await _create_user(user_repository, config, uow)

    response = await _sign_in(client, _EMAIL, _PASSWORD)

    assert response.status_code == 200
    assert response.json()["access_token"]
    assert SESSION_COOKIES[SessionAudience.CABINET].refresh in response.cookies


async def test_unknown_email_wrong_password_and_no_password_fail_alike(
    client: httpx.AsyncClient, user_repository: UserRepository, config: AppConfig, uow: UnitOfWork
) -> None:
    await _create_user(user_repository, config, uow)
    await _create_user(user_repository, config, uow, email="code-only@mail.ru", password_hash=None)

    responses = [
        await _sign_in(client, "nobody@mail.ru", _PASSWORD),
        await _sign_in(client, _EMAIL, "wrong password"),
        await _sign_in(client, "code-only@mail.ru", _PASSWORD),
    ]

    assert {(r.status_code, r.json()["code"], r.json()["detail"]) for r in responses} == {
        (401, "INVALID_CREDENTIALS", "Invalid email or password")
    }


async def test_refused_while_the_method_is_off(
    client: httpx.AsyncClient,
    user_repository: UserRepository,
    settings_repository: SettingsRepository,
    config: AppConfig,
    uow: UnitOfWork,
) -> None:
    await _create_user(user_repository, config, uow)
    async with uow:
        await settings_repository.update_cabinet_auth_settings(
            UpdateCabinetAuthSettingsDto(password_enabled=False)
        )

    response = await _sign_in(client, _EMAIL, _PASSWORD)

    assert (response.status_code, response.json()["code"]) == (401, "CABINET_PASSWORD_DISABLED")


async def test_staff_password_does_not_open_the_cabinet(
    client: httpx.AsyncClient, user_repository: UserRepository, config: AppConfig, uow: UnitOfWork
) -> None:
    await _create_user(user_repository, config, uow, login="boss", role=Role.ADMIN)

    response = await _sign_in(client, _EMAIL, _PASSWORD)

    assert (response.status_code, response.json()["code"]) == (401, "INVALID_CREDENTIALS")


async def test_blocked_customer_is_refused(
    client: httpx.AsyncClient, user_repository: UserRepository, config: AppConfig, uow: UnitOfWork
) -> None:
    await _create_user(user_repository, config, uow, is_blocked=True)

    response = await _sign_in(client, _EMAIL, _PASSWORD)

    assert (response.status_code, response.json()["code"]) == (403, "USER_BLOCKED")


async def test_wrong_passwords_count_against_the_daily_budget_and_a_right_one_does_not(
    client: httpx.AsyncClient,
    user_repository: UserRepository,
    config: AppConfig,
    uow: UnitOfWork,
    redis: Redis,
) -> None:
    await _create_user(user_repository, config, uow)

    await _sign_in(client, _EMAIL, "wrong password")
    await _sign_in(client, _EMAIL, _PASSWORD)

    key = f"{REDIS_KEY_PREFIX}cabinet:email_code_fail:password:{email_key(_EMAIL)}"
    assert int(await redis.get(key)) == 1


async def test_spent_daily_budget_refuses_the_right_password(
    client: httpx.AsyncClient,
    user_repository: UserRepository,
    config: AppConfig,
    uow: UnitOfWork,
    redis: Redis,
) -> None:
    await _create_user(user_repository, config, uow)
    await redis.set(f"{REDIS_KEY_PREFIX}cabinet:email_code_fail:password:{email_key(_EMAIL)}", 20)

    response = await _sign_in(client, _EMAIL, _PASSWORD)

    assert (response.status_code, response.json()["code"]) == (401, "INVALID_CREDENTIALS")
