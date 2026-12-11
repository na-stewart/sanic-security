import datetime
import functools

from sanic.log import logger
from sanic.request import Request
from tortoise.exceptions import DoesNotExist, ValidationError

from sanic_security.authorization import check_wildcard
from sanic_security.configuration import config
from sanic_security.exceptions import (
    AuthorizationError,
    CredentialsError,
    NotFoundError,
)
from sanic_security.models import Account, ApiKey
from sanic_security.utils import get_ip

"""
Copyright (c) 2020-present Nicholas Aidan Stewart

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


async def create_api_key(
    request: Request,
    account: Account | None,
    name: str,
    *permissions: str,
    expiration: int = None,
) -> tuple[ApiKey, str]:
    """
    Creates an API key that authenticates a client on behalf of an account, or anonymously if no account is passed.
    The key is only ever available here, as it is hashed before being stored, so it must be relayed to the user
    immediately.

    The permissions of a key with an account can only narrow what that account's roles already permit. The permissions
    of an anonymous key are granted outright as there is no account to limit them, so never pass permissions to an
    anonymous key that the client creating it has not been authorized for.

    Args:
        request (Request): Sanic request parameter.
        account (Account): The account the key authenticates as, typically the bearer of the client's authentication session. The key is anonymous if none.
        name (str): Label used to distinguish the key, such as the application or device utilizing it.
        *permissions (Tuple[str, ...]): What the key can authorize, must be in wildcard format. A key with an account is permitted everything the account is if none are provided, an anonymous key is permitted nothing.
        expiration (int): The amount of seconds till key expiration, overrides config.API_KEY_EXPIRATION. Setting to 0 will disable expiration.

    Returns:
        api_key, key

    Raises:
        CredentialsError
        DeletedError
        UnverifiedError
        DisabledError
    """
    if account:
        account.validate()
    name = name.strip() if isinstance(name, str) else None
    if not name:
        raise CredentialsError("API key name is required.")
    if not all(isinstance(p, str) and p.strip() for p in permissions):
        raise CredentialsError("API key permissions must be in wildcard format.")
    try:
        api_key, key = await ApiKey.new(
            account, name, [p.strip() for p in permissions], expiration
        )
    except ValidationError:
        raise CredentialsError("API key name must not exceed 255 characters.")
    logger.info(
        f"Client {get_ip(request)} has created API key {api_key.id} "
        f"{f'for account {account.id}' if account else 'anonymously'}."
    )
    return api_key, key


async def revoke_api_key(
    request: Request, account: Account | None, api_key_id: str
) -> ApiKey:
    """
    Revokes an API key belonging to an account, rendering it permanently unusable.

    Args:
        request (Request): Sanic request parameter.
        account (Account): The account the key must belong to, typically the bearer of the client's authentication session. Only an anonymous key can be revoked if none.
        api_key_id (str): The id of the key being revoked, not the key itself.

    Returns:
        api_key

    Raises:
        NotFoundError
        DeactivatedError
    """
    try:
        api_key = await (
            ApiKey.filter(id=api_key_id, bearer=account, deleted=False)
            if account
            else ApiKey.filter(id=api_key_id, bearer_id__isnull=True, deleted=False)
        ).get()
    except (DoesNotExist, ValidationError):
        raise NotFoundError("API key could not be found.")
    await api_key.revoke()
    logger.info(f"Client {get_ip(request)} has revoked API key {api_key.id}.")
    return api_key


def get_api_key(request: Request) -> str:
    """
    Retrieves the API key provided by the client, either as a bearer token via the authorization header or via
    the header defined by config.API_KEY_HEADER.

    Args:
        request (Request): Sanic request parameter.

    Returns:
        key

    Raises:
        CredentialsError
    """
    authorization = request.headers.get("Authorization", "").split()
    if len(authorization) == 2 and authorization[0].lower() == "bearer":
        return authorization[1]
    key = request.headers.get(config.API_KEY_HEADER, "").strip()
    if not key:
        raise CredentialsError("API key not provided.", 401)
    return key


async def authenticate_api_key(request: Request) -> ApiKey:
    """
    Validates client's API key and the account it belongs to, if any.

    Args:
        request (Request): Sanic request parameter.

    Returns:
        api_key

    Raises:
        CredentialsError
        DeletedError
        ExpiredError
        DeactivatedError
        UnverifiedError
        DisabledError
    """
    try:
        api_key = await ApiKey.get_via_key(get_api_key(request))
    except NotFoundError:
        logger.warning(
            f"Client {get_ip(request)} attempted to utilize an invalid API key."
        )
        raise CredentialsError("Invalid API key.", 401)
    api_key.validate()
    if not api_key.anonymous:
        api_key.bearer.validate()
    now = datetime.datetime.now(datetime.UTC)
    # Recorded at most once a minute so that authenticating does not cost a write on every request.
    if not api_key.last_used or now - api_key.last_used > datetime.timedelta(minutes=1):
        await ApiKey.filter(id=api_key.id).update(last_used=now)
        api_key.last_used = now
    request.ctx.api_key = api_key
    return api_key


async def check_api_key_permissions(
    request: Request, *required_permissions: str
) -> ApiKey:
    """
    Authenticates client's API key and determines if it has sufficient permissions for an action.

    A permission must be granted by the roles of the account the key belongs to, and by the key itself if the key
    was created with permissions. A key can therefor never authorize more than its account can.

    An anonymous key has no account, so a permission only has to be granted by the key itself. An anonymous key
    created without permissions authorizes nothing.

    Args:
        request (Request): Sanic request parameter.
        *required_permissions (Tuple[str, ...]): The permissions required to authorize an action.

    Returns:
        api_key

    Raises:
        CredentialsError
        DeletedError
        ExpiredError
        DeactivatedError
        UnverifiedError
        DisabledError
        AuthorizationError
    """
    api_key = await authenticate_api_key(request)
    key_permissions = api_key.permissions or []
    if api_key.anonymous:
        account_permissions = None
    else:
        account_permissions = [
            permission
            for role in await api_key.bearer.roles.filter(deleted=False).all()
            for permission in role.permissions or []
        ]

    def granted(permissions: list[str], required_permission: str) -> bool:
        return any(
            check_wildcard(permission, required_permission)
            for permission in permissions
        )

    for required_permission in required_permissions:
        if api_key.anonymous:
            permitted = granted(key_permissions, required_permission)
        else:
            permitted = granted(account_permissions, required_permission) and (
                not key_permissions or granted(key_permissions, required_permission)
            )
        if permitted:
            return api_key
    logger.warning(
        f"Client {get_ip(request)} with API key {api_key.id} attempted an unauthorized action."
    )
    raise AuthorizationError("Insufficient permissions required for this action.")


def requires_api_key(*required_permissions: str):
    """
    Authenticates client's API key and, if any permissions are passed, determines if it has sufficient permissions
    for an action.

    Args:
        *required_permissions (Tuple[str, ...]): The permissions required to authorize an action.

    Example:
        This method is not called directly and instead used as a decorator:

            @app.get("api/weather")
            @requires_api_key
            async def on_weather(request):
                return text(f"Key belongs to {request.ctx.api_key.bearer.username}.")

            @app.post("api/printer")
            @requires_api_key("printer:query", "printer:print")
            async def on_print(request):
                return text("Key permitted.")

    Raises:
        CredentialsError
        DeletedError
        ExpiredError
        DeactivatedError
        UnverifiedError
        DisabledError
        AuthorizationError
    """

    def decorator(func, permissions=required_permissions):
        @functools.wraps(func)
        async def wrapper(request, *args, **kwargs):
            if permissions:
                await check_api_key_permissions(request, *permissions)
            else:
                await authenticate_api_key(request)
            return await func(request, *args, **kwargs)

        return wrapper

    if len(required_permissions) == 1 and callable(required_permissions[0]):
        return decorator(required_permissions[0], ())
    return decorator
