import functools
import re
import warnings
from contextlib import suppress

from argon2.exceptions import VerificationError, InvalidHashError
from sanic import Sanic
from sanic.log import logger
from sanic.request import Request
from tortoise.exceptions import DoesNotExist, ValidationError, IntegrityError

from sanic_security.configuration import config, DEFAULT_CONFIG
from sanic_security.exceptions import (
    CredentialsError,
    DeactivatedError,
    ExpiredError,
    AuditWarning,
    ChallengeError,
    NotFoundError,
)
from sanic_security.models import Account, AuthenticationSession, Role, TwoStepSession
from sanic_security.utils import get_ip, password_hasher, get_decoy_hash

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


async def register(
    request: Request,
    verified: bool = False,
    disabled: bool = False,
    *,
    email: str = None,
    username: str = None,
    password: str = None,
    phone: str = None,
) -> Account:
    """
    Registers a new account that can be logged into.

    Args:
        request (Request): Sanic request parameter. Request body should contain form-data with the following argument(s): email, username, password, phone (including country code).
        verified (bool): Sets the verification requirement for the account being registered.
        disabled (bool): Renders the account being registered unusable until manual activation.
        email (str): Overrides the email retrieved via the request form-data.
        username (str): Overrides the username retrieved via the request form-data.
        password (str): Overrides the password retrieved via the request form-data.
        phone (str): Overrides the phone number retrieved via the request form-data.

    Returns:
        account

    Raises:
        CredentialsError
    """
    email = email or request.form.get("email")
    if not email:
        raise CredentialsError("Invalid email or phone number.")
    try:
        account = await Account.create(
            email=email.lower(),
            username=username or request.form.get("username"),
            password=password_hasher.hash(
                validate_password(password or request.form.get("password"))
            ),
            phone=phone or request.form.get("phone"),
            verified=verified,
            disabled=disabled,
        )
        logger.info(f"Client {get_ip(request)} has registered account {account.id}.")
        return account
    except ValidationError as e:
        raise CredentialsError(
            "Username must be 3-32 characters long."
            if "username" in e.args[0]
            else "Invalid email or phone number."
        )
    except IntegrityError as e:
        raise CredentialsError(
            f"An account with this {"username" if "username" in str(e.args[0]) else "email or phone number"} "
            "may already exist.",
            409,
        )


async def login(
    request: Request,
    *,
    require_second_factor: bool = False,
    email: str = None,
    password: str = None,
) -> AuthenticationSession:
    """
    Login with email or username (if enabled) and password.

    Args:
        request (Request): Sanic request parameter, login credentials are retrieved via the authorization header.
        require_second_factor (bool): Determines authentication session second factor requirement on login.
        email (str): Email (or username) of account being logged into, overrides account retrieved via authorization header.
        password (str): Overrides user's password attempt retrieved via the authorization header.

    Returns:
        authentication_session

    Raises:
        CredentialsError
        DeletedError
        UnverifiedError
        DisabledError
    """
    try:
        if not email:
            account, password = await Account.get_via_header(request)
        elif not password:
            raise CredentialsError("Password parameter is empty.")
        else:
            account = await Account.get_via_credential(email)
    except NotFoundError:
        with suppress(VerificationError, InvalidHashError):
            password_hasher.verify(get_decoy_hash(), "decoy")
        logger.warning(
            f"Client {get_ip(request)} has failed to log into an account that does not exist."
        )
        raise CredentialsError("Incorrect email or password.", 401)
    if account.locked:
        logger.warning(
            f"Client {get_ip(request)} attempted to log into locked account {account.id}."
        )
        raise CredentialsError("Too many failed login attempts, try again later.", 429)
    try:
        password_hasher.verify(account.password, password)
    except (VerificationError, InvalidHashError):
        await account.record_failed_login()
        logger.warning(
            f"Client {get_ip(request)} has failed to log into account {account.id}."
        )
        raise CredentialsError("Incorrect email or password.", 401)
    await account.record_successful_login()
    if password_hasher.check_needs_rehash(account.password):
        account.password = password_hasher.hash(password)
        await account.save(update_fields=["password"])
    account.validate()
    authentication_session = await AuthenticationSession.new(
        request, account, requires_second_factor=require_second_factor
    )
    logger.info(
        f"Client {get_ip(request)} has logged in with authentication session {authentication_session.id}."
    )
    return authentication_session


async def logout(request: Request) -> AuthenticationSession:
    """
    Deactivates client's authentication session.

    Args:
        request (Request): Sanic request parameter.

    Raises:
        NotFoundError
        JWTDecodeError
        DeactivatedError

    Returns:
        authentication_session
    """
    authentication_session = await AuthenticationSession.decode(request)
    if not authentication_session.active:
        raise DeactivatedError("Already logged out.", 403)
    authentication_session.active = False
    await authentication_session.save(update_fields=["active"])
    logger.info(
        f"Client {get_ip(request)} has logged out with authentication session {authentication_session.id}."
    )
    return authentication_session


async def change_password(
    request: Request,
    account: Account,
    password: str = None,
    current_password: str = None,
) -> Account:
    """
    Changes the password of an account, requiring its current password. Every authentication session of the account
    is deactivated other than the client's.

    Args:
        request (Request): Sanic request parameter. Request body should contain form-data with the following argument(s): current-password, password.
        account (Account): The account having its password changed, typically the bearer of the client's authentication session.
        password (str): Overrides the new password retrieved via the request form-data.
        current_password (str): Overrides the current password retrieved via the request form-data.

    Returns:
        account

    Raises:
        CredentialsError
    """
    if not account.password:
        raise CredentialsError(
            "Account has no password to change, it must be reset instead."
        )
    if account.locked:
        raise CredentialsError("Too many failed login attempts, try again later.", 429)
    try:
        password_hasher.verify(
            account.password,
            current_password or request.form.get("current-password") or "",
        )
    except (VerificationError, InvalidHashError):
        # Counted as a failed login so that the current password cannot be guessed here without limit.
        await account.record_failed_login()
        logger.warning(
            f"Client {get_ip(request)} has failed to change the password of account {account.id}."
        )
        raise CredentialsError("Incorrect password.", 401)
    await update_password(
        account,
        password or request.form.get("password"),
        getattr(request.ctx, "session", None),
    )
    logger.info(
        f"Client {get_ip(request)} has changed the password of account {account.id}."
    )
    return account


async def reset_password(
    request: Request, account: Account, password: str = None
) -> Account:
    """
    Resets the password of an account without requiring its current password, the client must therefore have been
    verified beforehand via two-step verification or other method. Every authentication session of the account is
    deactivated.

    Args:
        request (Request): Sanic request parameter. Request body should contain form-data with the following argument(s): password.
        account (Account): The account having its password reset, typically the bearer of the client's two-step session.
        password (str): Overrides the new password retrieved via the request form-data.

    Returns:
        account

    Raises:
        CredentialsError
    """
    await update_password(account, password or request.form.get("password"))
    logger.info(
        f"Client {get_ip(request)} has reset the password of account {account.id}."
    )
    return account


async def update_password(
    account: Account, password: str, session: AuthenticationSession = None
) -> None:
    """
    Stores a new password for an account, clears its failed logins, and deactivates its authentication sessions.

    Args:
        account (Account): The account having its password updated.
        password (str): The new password, must meet formatting requirements and differ from the current password.
        session (AuthenticationSession): Authentication session that remains active.

    Raises:
        CredentialsError
    """
    validate_password(password)
    with suppress(VerificationError, InvalidHashError):
        password_hasher.verify(account.password, password)
        raise CredentialsError("Password must differ from the current password.")
    account.password = password_hasher.hash(password)
    account.login_attempts = 0
    account.locked_until = None
    await account.save(update_fields=["password", "login_attempts", "locked_until"])
    for authentication_session in await AuthenticationSession.filter(
        bearer=account, active=True, deleted=False
    ).all():
        if not session or authentication_session.id != session.id:
            authentication_session.active = False
            await authentication_session.save(update_fields=["active"])


async def fulfill_second_factor(
    request: Request, code: str = None
) -> AuthenticationSession:
    """
    Fulfills client authentication session's second factor requirement via two-step session code.

    Args:
        request (Request): Sanic request parameter. Request body should contain form-data with the following argument(s): code.
        code (str): Overrides the code retrieved via the request form-data.

    Raises:
        NotFoundError
        JWTDecodeError
        DeletedError
        ExpiredError
        DeactivatedError
        ChallengeError
        MaxedOutChallengeError

    Returns:
         authentication_session
    """
    authentication_session = await AuthenticationSession.decode(request)
    if not authentication_session.requires_second_factor:
        raise DeactivatedError("Session second factor requirement already met.", 403)
    two_step_session = await TwoStepSession.decode(request, tag="2fa")
    if two_step_session.bearer_id != authentication_session.bearer_id:
        raise ChallengeError("Two-step session does not belong to this account.")
    two_step_session.validate()
    await two_step_session.check_code(code or request.form.get("code"))
    authentication_session.requires_second_factor = False
    await authentication_session.save(update_fields=["requires_second_factor"])
    logger.info(
        f"Client {get_ip(request)} has fulfilled authentication session {authentication_session.id} second factor."
    )
    return authentication_session


async def authenticate(request: Request) -> AuthenticationSession:
    """
    Validates client's authentication session and account. New/Refreshed session automatically returned if client's
    session expired during authentication.

    Args:
        request (Request): Sanic request parameter.

    Returns:
        authentication_session

    Raises:
        NotFoundError
        JWTDecodeError
        DeletedError
        DeactivatedError
        UnverifiedError
        DisabledError
        SecondFactorRequiredError
        ExpiredError
        CredentialsError
    """

    authentication_session = await AuthenticationSession.decode(request)
    if (
        config.IP_RECOGNITION
        and not await AuthenticationSession.filter(
            bearer_id=authentication_session.bearer_id,
            active=True,
            deleted=False,
            ip=get_ip(request),
        ).exists()
    ):
        logger.warning(
            f"Unrecognized client {get_ip(request)} attempted to utilize authentication session {authentication_session.id}."
        )
        if authentication_session.active:
            authentication_session.active = False
            await authentication_session.save(update_fields=["active"])
        raise DeactivatedError("Client is unrecognized.")
    try:
        authentication_session.validate()
        if not authentication_session.anonymous:
            authentication_session.bearer.validate()
    except ExpiredError:
        authentication_session = await authentication_session.refresh(request)
        authentication_session.is_refresh = True
        request.ctx.session = authentication_session
    return authentication_session


def requires_authentication(arg=None):
    """
    Validates client's authentication session and account. New/Refreshed session automatically returned if client's
    session expired during authentication.

    Example:
        This method is not called directly and instead used as a decorator:

            @app.post('api/authenticate')
            @requires_authentication
            async def on_authenticate(request):
                return text('User is authenticated!')

    Raises:
        NotFoundError
        JWTDecodeError
        DeletedError
        DeactivatedError
        UnverifiedError
        DisabledError
        SecondFactorRequiredError
        ExpiredError
    """

    def decorator(func):
        @functools.wraps(func)
        async def wrapper(request, *args, **kwargs):
            await authenticate(request)
            return await func(request, *args, **kwargs)

        return wrapper

    return decorator(arg) if callable(arg) else decorator


def validate_password(password: str) -> str:
    """
    Validates password formatting requirements.

    Args:
        password (str): Password being validated.

    Returns:
        password

    Raises:
        CredentialsError
    """
    if (
        not password
        or len(password) < config.PASSWORD_MIN_LENGTH
        or not re.search(r"^(?=.*[A-Z])(?=.*\d)(?=.*[@#$%^&+=!]).*$", password)
    ):
        raise CredentialsError(
            f"Password must be at least {config.PASSWORD_MIN_LENGTH} characters long and contain one capital "
            "letter, one number, and one special character.",
            400,
        )
    return password


def initialize_security(app: Sanic, create_root: bool = False) -> None:
    """
    Audits configuration, creates root administrator account, and attaches session middleware. The middleware also
    handles OAuth, which does not require its dependencies to be installed unless it is utilized.

    Args:
        app (Sanic): Sanic application instance.
        create_root (bool): Determines root account creation on initialization.
    """

    @app.listener("before_server_start")
    async def audit_configuration(app, loop):
        if config.SECRET == DEFAULT_CONFIG["SECRET"]:
            raise ValueError("Secret must be changed from default.")
        if not config.SESSION_HTTPONLY:
            warnings.warn("HttpOnly should be enabled.", AuditWarning, 2)
        if not config.SESSION_SECURE:
            warnings.warn("Secure should be enabled.", AuditWarning, 2)
        if not config.SESSION_SAMESITE or config.SESSION_SAMESITE.lower() == "none":
            warnings.warn("SameSite should not be none.", AuditWarning, 2)
        if not config.SESSION_DOMAIN:
            warnings.warn("Domain should not be none.", AuditWarning, 2)
        if (
            create_root
            and config.INITIAL_ADMIN_EMAIL == DEFAULT_CONFIG["INITIAL_ADMIN_EMAIL"]
        ):
            warnings.warn(
                "Initial admin email should be changed from default.", AuditWarning, 2
            )
        if (
            create_root
            and config.INITIAL_ADMIN_PASSWORD
            == DEFAULT_CONFIG["INITIAL_ADMIN_PASSWORD"]
        ):
            raise ValueError("Initial admin password must be changed from default.")

    @app.listener("before_server_start")
    async def create_root_account(app, loop):
        if not create_root:
            return
        try:
            role = await Role.filter(name="Root").get()
        except DoesNotExist:
            role = await Role.create(
                description="Has administrator abilities, assign sparingly.",
                permissions=["*:*"],
                name="Root",
            )
        try:
            account = await Account.filter(email=config.INITIAL_ADMIN_EMAIL).get()
            await account.fetch_related("roles")
            if role not in account.roles:
                await account.roles.add(role)
                logger.warning("Initial admin account role has been reinstated.")
        except DoesNotExist:
            account = await Account.create(
                username="Root",
                email=config.INITIAL_ADMIN_EMAIL,
                password=password_hasher.hash(
                    validate_password(config.INITIAL_ADMIN_PASSWORD)
                ),
                verified=True,
            )
            await account.roles.add(role)
            logger.info("Initial admin account created.")

    @app.on_response
    async def session_middleware(request, response):
        if hasattr(request.ctx, "session"):
            if getattr(request.ctx.session, "is_refresh", False):
                request.ctx.session.encode(response)
            elif not request.ctx.session.active:
                response.delete_cookie(
                    f"{config.SESSION_PREFIX}_{request.ctx.session.__class__.__name__[:7].lower()}",
                    domain=config.SESSION_DOMAIN,
                )
        if getattr(request.ctx, "oauth_state_used", False):
            response.delete_cookie(
                f"{config.SESSION_PREFIX}_oauth_state", domain=config.SESSION_DOMAIN
            )
        if hasattr(request.ctx, "oauth"):
            if request.ctx.oauth.get("is_refresh"):
                # Imported here as OAuth dependencies are optional, and are installed if a token was refreshed.
                from sanic_security.oauth import oauth_encode

                del request.ctx.oauth["is_refresh"]
                oauth_encode(response, request.ctx.oauth)
            elif request.ctx.oauth.get("revoked"):
                response.delete_cookie(
                    f"{config.SESSION_PREFIX}_oauth", domain=config.SESSION_DOMAIN
                )
