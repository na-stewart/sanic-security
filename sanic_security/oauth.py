import base64
import functools
import hashlib
import hmac
import json
import secrets
import time
from contextlib import suppress

import jwt
from cryptography.fernet import Fernet, InvalidToken
from httpx_oauth.exceptions import GetIdEmailError
from httpx_oauth.oauth2 import (
    BaseOAuth2,
    RefreshTokenError,
    RevokeTokenError,
    RevokeTokenNotSupportedError,
    GetAccessTokenError,
)
from jwt import InvalidTokenError
from sanic import Request, HTTPResponse, Sanic, redirect
from sanic.log import logger
from tortoise.exceptions import IntegrityError, DoesNotExist

from sanic_security.configuration import config
from sanic_security.exceptions import (
    CredentialsError,
    OAuthError,
)
from sanic_security.models import Account, AuthenticationSession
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


async def oauth_redirect(
    client: BaseOAuth2,
    redirect_uri: str = None,
    scope: list[str] = None,
    **kwargs,
) -> HTTPResponse:
    """
    Redirects the user to the OAuth provider for authorization. A random state is sent with the user and stored
    in a cookie, which the callback requires to match. This proves the authorization being completed was started
    by the same browser, without it an attacker could have a victim unknowingly log into the attacker's account.

    Args:
        client (BaseOAuth2): OAuth provider.
        redirect_uri (str): The URL the user is redirected to after authorization, defaults to config.OAUTH_REDIRECT.
        scope (list[str]): The scopes being requested, defaults to the base scopes of the provider.
        **kwargs: Extra arguments passed to the provider when retrieving the authorization URL, such as code_challenge.

    Returns:
        redirect_response
    """
    state = secrets.token_urlsafe(32)
    response = redirect(
        await client.get_authorization_url(
            redirect_uri or config.OAUTH_REDIRECT,
            state=state,
            scope=scope or client.base_scopes,
            **kwargs,
        )
    )
    response.cookies.add_cookie(
        f"{config.SESSION_PREFIX}_oauth_state",
        state,
        httponly=True,
        # Must be sent when the provider redirects the user back, which a strict cookie would not be.
        samesite="Lax",
        secure=config.SESSION_SECURE,
        domain=config.SESSION_DOMAIN,
        max_age=600,
    )
    return response


def verify_oauth_state(request: Request) -> None:
    """
    Determines if the state returned by the OAuth provider matches the state stored when the user was redirected.

    Args:
        request (Request): Sanic request parameter.

    Raises:
        OAuthError
    """
    expected_state = request.cookies.get(f"{config.SESSION_PREFIX}_oauth_state")
    state = request.args.get("state")
    request.ctx.oauth_state_used = True
    if (
        not expected_state
        or not state
        or not hmac.compare_digest(expected_state.encode(), state.encode())
    ):
        logger.warning(
            f"Client {get_ip(request)} completed an OAuth flow with a missing or mismatched state."
        )
        raise OAuthError(
            "OAuth state is missing or does not match, restart the authorization flow."
        )


async def oauth_callback(
    request: Request,
    client: BaseOAuth2,
    redirect_uri: str = None,
    code_verifier: str = None,
    link: bool = True,
    verify_state: bool = True,
) -> tuple[dict, AuthenticationSession]:
    """
    Requests an access token using the authorization code obtained after the user has authorized the application.
    An account is retrieved if it already exists, created if it doesn't, and the user is logged in.

    Args:
        request (Request): Sanic request parameter.
        client (BaseOAuth2): OAuth provider.
        redirect_uri (str): The URL where the user was redirected after authorization, defaults to config.OAUTH_REDIRECT.
        code_verifier (str): Optional code verifier used in the [PKCE](https://datatracker.ietf.org/doc/html/rfc7636)) flow.
        link (bool): Determines if client is logged into account on OAuth flow completion.
        verify_state (bool): Requires the state stored by oauth_redirect to match. Only disable if the state is verified elsewhere.

    Raises:
        CredentialsError
        OAuthError

    Returns:
        token_info, authentication_session
    """
    if verify_state:
        verify_oauth_state(request)
    try:
        token_info = await client.get_access_token(
            request.args.get("code"),
            redirect_uri or config.OAUTH_REDIRECT,
            code_verifier,
        )
        if "expires_at" not in token_info:
            token_info["expires_at"] = time.time() + token_info["expires_in"]
        authentication_session = None
        if link:
            provider_id, email = await client.get_id_email(token_info["access_token"])
            if not email:
                raise OAuthError("OAuth provider did not provide an email.")
            email = email.lower()
            # Identifiers are only unique to the provider issuing them, so the provider is stored alongside.
            oauth_id = f"{client.name}:{provider_id}"
            try:
                account = await Account.get(oauth_id=oauth_id)
            except DoesNotExist:
                # Accounts linked before providers were stored are claimed by the first provider logged in with.
                account = (
                    await Account.filter(oauth_id=provider_id).first()
                    if ":" not in str(provider_id)
                    else None
                )
                if account:
                    account.oauth_id = oauth_id
                    await account.save(update_fields=["oauth_id"])
                else:
                    username = email.split("@")[0][:32]
                    # Usernames must be unique when they can be logged in with.
                    if (
                        config.ALLOW_LOGIN_WITH_USERNAME
                        and await Account.filter(username=username).exists()
                    ):
                        username = f"{username[:25]}_{secrets.token_hex(3)}"
                    account = await Account.create(
                        email=email,
                        username=username,
                        password="",
                        oauth_id=oauth_id,
                        verified=True,
                    )
            authentication_session = await AuthenticationSession.new(request, account)
        logger.info(
            f"Client {get_ip(request)} has logged in via {client.__class__.__name__} with authentication session {authentication_session.id if link else None}."
        )
        return token_info, authentication_session
    except IntegrityError:
        raise CredentialsError(
            "Account may not be linked to this OAuth provider if it already exists.",
            409,
        )
    except GetAccessTokenError as e:
        raise OAuthError(f"Failed to retrieve access token: {e.response.text}")
    except GetIdEmailError as e:
        raise OAuthError(f"Failed to retrieve id and email: {e.response.text}")


def get_oauth_cipher() -> Fernet:
    """
    Cipher used to encrypt token info, keyed with a value derived from config.SECRET.

    Returns:
        cipher
    """
    return Fernet(
        base64.urlsafe_b64encode(
            hashlib.sha256(
                b"sanic-security-oauth" + str(config.SECRET).encode()
            ).digest()
        )
    )


def oauth_encode(response: HTTPResponse, token_info: dict) -> None:
    """
    Encrypts token info and then is stored in a cookie. Encryption prevents the access and refresh tokens from
    being read by anything able to see the cookie, and also authenticates it.

    Args:
        response (HTTPResponse): Sanic response used to store encrypted token info into a cookie on the client.
        token_info (dict): OAuth access token.
    """
    response.cookies.add_cookie(
        f"{config.SESSION_PREFIX}_oauth",
        get_oauth_cipher().encrypt(json.dumps(token_info).encode()).decode(),
        httponly=config.SESSION_HTTPONLY,
        samesite=config.SESSION_SAMESITE,
        secure=config.SESSION_SECURE,
        domain=config.SESSION_DOMAIN,
        max_age=token_info["expires_in"] + config.AUTHENTICATION_REFRESH_EXPIRATION,
    )


async def oauth_decode(request: Request, client: BaseOAuth2, refresh=True) -> dict:
    """
    Decrypts client cookie into token info.

    Args:
        request (Request): Sanic request parameter.
        client (BaseOAuth2): OAuth provider.
        refresh (bool): Determines that the decoded access token is refreshed during expiration.

    Raises:
        OAuthError

    Returns:
        token_info
    """
    cookie = request.cookies.get(f"{config.SESSION_PREFIX}_oauth")
    try:
        if not cookie:
            raise InvalidTokenError
        try:
            token_info = json.loads(get_oauth_cipher().decrypt(cookie.encode()))
        except InvalidToken:
            token_info = jwt.decode(
                cookie,
                config.PUBLIC_SECRET or config.SECRET,
                algorithms=[config.SESSION_ENCODING_ALGORITHM],
            )
        if refresh and time.time() > token_info["expires_at"]:
            token_info = await client.refresh_token(token_info.get("refresh_token"))
            token_info["is_refresh"] = True
            if "expires_at" not in token_info:
                token_info["expires_at"] = time.time() + token_info["expires_in"]
        request.ctx.oauth = token_info
        return token_info
    except RefreshTokenError as e:
        raise OAuthError(f"Failed to refresh access token: {e.response.text}")
    except (InvalidTokenError, KeyError):
        raise OAuthError("Access token invalid, not provided, or expired.", 400)


async def oauth_revoke(request: Request, client: BaseOAuth2) -> dict:
    """
    Revokes the client's access token.

    Args:
        request (Request): Sanic request parameter.
        client (BaseOAuth2): OAuth provider.

    Raises:
        OAuthError
    """
    if request.cookies.get(f"{config.SESSION_PREFIX}_oauth"):
        try:
            token_info = await oauth_decode(request, client, False)
            request.ctx.oauth["revoked"] = True
            with suppress(RevokeTokenNotSupportedError):
                await client.revoke_token(
                    token_info.get("access_token"), "access_token"
                )
            return token_info
        except RevokeTokenError as e:
            raise OAuthError(f"Failed to revoke access token {e.response.text}")


def requires_oauth(client: BaseOAuth2):
    """
    Decrypts client cookie into an access token.

    Args:
        client (BaseOAuth2): OAuth provider.

    Example:
        This method is not called directly and instead used as a decorator:

            @app.get('api/oauth')
            @requires_oauth
            async def on_oauth(request):
                return text('Access token retrieved!')

    Raises:
        OAuthError
    """

    def decorator(func):
        @functools.wraps(func)
        async def wrapper(request, *args, **kwargs):
            await oauth_decode(request, client)
            return await func(request, *args, **kwargs)

        return wrapper

    return decorator


def initialize_oauth(app: Sanic) -> None:
    """
    Attaches session middleware.

    Args:
        app (Sanic): Sanic application instance.
    """

    @app.on_response
    async def session_middleware(request, response):
        if getattr(request.ctx, "oauth_state_used", False):
            response.delete_cookie(
                f"{config.SESSION_PREFIX}_oauth_state", domain=config.SESSION_DOMAIN
            )
        if hasattr(request.ctx, "oauth"):
            if request.ctx.oauth.get("is_refresh"):
                del request.ctx.oauth["is_refresh"]
                oauth_encode(response, request.ctx.oauth)
            elif request.ctx.oauth.get("revoked"):
                response.delete_cookie(
                    f"{config.SESSION_PREFIX}_oauth", domain=config.SESSION_DOMAIN
                )
