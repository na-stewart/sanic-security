import datetime
import traceback

from httpx_oauth.clients.google import GoogleOAuth2
from httpx_oauth.oauth2 import BaseOAuth2
from sanic import Sanic, text, raw
from tortoise import Tortoise
from tortoise.contrib.sanic import register_tortoise

from sanic_security.authentication import (
    login,
    register,
    requires_authentication,
    logout,
    fulfill_second_factor,
    initialize_security,
    change_password,
    reset_password,
)
from sanic_security.api_keys import (
    create_api_key,
    revoke_api_key,
    revoke_all_api_keys,
    requires_api_key,
    check_api_key_permissions,
)
from sanic_security.authorization import (
    assign_role,
    check_permissions,
    check_roles,
)
from sanic_security.configuration import config
from sanic_security.exceptions import SecurityError
from sanic_security.models import (
    Account,
    CaptchaSession,
    AuthenticationSession,
    ApiKey,
)
from sanic_security.oauth import (
    oauth_encode,
    oauth_redirect,
    oauth_callback,
    oauth_decode,
    oauth_revoke,
)
from sanic_security.utils import json, str_to_bool, password_hasher
from sanic_security.verification import (
    request_two_step_verification,
    requires_two_step_verification,
    verify_account,
    requires_captcha,
)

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


class StandInOAuth2(BaseOAuth2):
    """OAuth provider that requires no network. The id and email of the user are read from the authorization code."""

    def __init__(self, name: str):
        super().__init__(
            "client",
            "secret",
            "http://127.0.0.1/authorize",
            "http://127.0.0.1/token",
            name=name,
            base_scopes=["email"],
        )

    async def get_access_token(self, code, redirect_uri, code_verifier=None):
        return {
            "access_token": code,
            "refresh_token": code,
            "expires_in": -1 if code.endswith("|expired") else 3600,
        }

    async def refresh_token(self, refresh_token):
        return {
            "access_token": refresh_token.removesuffix("|expired"),
            "refresh_token": refresh_token,
            "expires_in": 3600,
        }

    async def get_id_email(self, token):
        provider_id, email, *_ = token.split("|")
        return provider_id, email or None


app = Sanic("tests")
app.config.REAL_IP_HEADER = (
    "X-Real-IP"  # Allows tests to act as clients with different ip addresses.
)
google_oauth = GoogleOAuth2(config.OAUTH_CLIENT, config.OAUTH_SECRET)
stand_in_oauth = {name: StandInOAuth2(name) for name in ("first", "second")}


@app.post("api/test/auth/register")
async def on_register(request):
    """Register an account with email and password, values in the query override those in the form."""
    account = await register(
        request,
        verified=str_to_bool(request.form.get("verified")),
        disabled=str_to_bool(request.form.get("disabled")),
        email=request.args.get("email"),
        username=request.args.get("username"),
        password=request.args.get("password"),
        phone=request.args.get("phone"),
    )
    if not account.verified:
        two_step_session = await request_two_step_verification(request, account, "2fa")
        response = json(
            "Registration successful! Verification required.", two_step_session.code
        )
        two_step_session.encode(response)
    else:
        response = json("Registration successful!", account.json)
    return response


@app.post("api/test/auth/verify")
async def on_verify(request):
    """Verifies client account."""
    two_step_session = await verify_account(request)
    return json(
        "You have verified your account and may login!", two_step_session.bearer.json
    )


@app.post("api/test/auth/login")
async def on_login(request):
    """Login to an account with an email and password."""
    authentication_session = await login(
        request,
        require_second_factor=str_to_bool(
            request.args.get("two-factor-authentication")
        ),
    )
    if str_to_bool(request.args.get("two-factor-authentication")):
        two_step_session = await request_two_step_verification(
            request, authentication_session.bearer, "2fa"
        )
        response = json(
            "Login successful! Two-factor authentication required.",
            two_step_session.code,
        )
        two_step_session.encode(response)
    else:
        response = json("Login successful!", authentication_session.json)
    authentication_session.encode(response)
    return response


@app.post("api/test/auth/login/anon")
async def on_login_anonymous(request):
    """Login as anonymous user."""
    authentication_session = await AuthenticationSession.new(request)
    response = json(
        "Anonymous user now associated with session!", authentication_session.json
    )
    authentication_session.encode(response)
    return response


@app.post("api/test/auth/validate-2fa")
async def on_two_factor_authentication(request):
    """Fulfills client authentication session's second factor requirement."""
    authentication_session = await fulfill_second_factor(request)
    response = json(
        "Authentication session second-factor fulfilled! You are now authenticated.",
        authentication_session.bearer.json,
    )
    return response


@app.post("api/test/auth/logout")
async def on_logout(request):
    """Logout of currently logged in account."""
    authentication_session = await logout(request)
    await oauth_revoke(request, google_oauth)
    response = json("Logout successful!", authentication_session.json)
    return response


@app.post("api/test/auth")
@requires_authentication
async def on_authenticate(request):
    """Authenticate client session and account."""
    response = json(
        "Authenticated!",
        {
            "bearer": (
                request.ctx.session.bearer.json
                if not request.ctx.session.anonymous
                else None
            ),
            "refresh": request.ctx.session.is_refresh,
        },
    )
    return response


@app.post("api/test/auth/expire")
@requires_authentication
async def on_authentication_expire(request):
    """Expire client's session, and the period in which it can be refreshed if requested."""
    request.ctx.session.expiration_date = datetime.datetime.now(datetime.UTC)
    if str_to_bool(request.form.get("refresh")):
        request.ctx.session.refresh_expiration_date = (
            request.ctx.session.expiration_date
        )
    await request.ctx.session.save(
        update_fields=["expiration_date", "refresh_expiration_date"]
    )
    return json("Authentication expired!", request.ctx.session.json)


@app.get("api/test/auth/associated")
@requires_authentication
async def on_get_associated_authentication_sessions(request):
    """Retrieves authentication sessions associated with logged in account."""
    authentication_sessions = await AuthenticationSession.get_associated(
        request.ctx.session.bearer
    )
    return json(
        "Associated authentication sessions retrieved!",
        [auth_session.json for auth_session in authentication_sessions],
    )


@app.get("api/test/capt/request")
async def on_captcha_request(request):
    """Request captcha with solution in response."""
    captcha_session = await CaptchaSession.new(request)
    response = json("Captcha request successful!", captcha_session.code)
    captcha_session.encode(response)
    return response


@app.get("api/test/capt/image")
async def on_captcha_image(request):
    """Request captcha image."""
    captcha_session = await CaptchaSession.decode(request)
    return raw(captcha_session.get_image(), content_type="image/jpeg")


@app.get("api/test/capt/audio")
async def on_captcha_audio(request):
    """Request captcha audio."""
    captcha_session = await CaptchaSession.decode(request)
    return raw(captcha_session.get_audio(), content_type="audio/mpeg")


@app.post("api/test/capt")
@requires_captcha
async def on_captcha_attempt(request):
    """Attempt captcha challenge."""
    return json("Captcha attempt successful!", request.ctx.session.json)


@app.post("api/test/two-step/request")
async def on_request_verification(request):
    """Request two-step verification with code in the response."""
    two_step_session = await request_two_step_verification(request, tag="forgot-pass")
    response = json("Verification request successful!", two_step_session.code)
    two_step_session.encode(response)
    return response


@app.post("api/test/two-step")
@requires_two_step_verification("forgot-pass")
async def on_verification_attempt(request):
    """Attempt two-step verification challenge."""
    return json("Two step verification attempt successful!", request.ctx.session.json)


@app.post("api/test/auth/password")
@requires_authentication
async def on_change_password(request):
    """Change the password of the authenticated account."""
    account = await change_password(request, request.ctx.session.bearer)
    return json("Password changed!", account.json)


@app.post("api/test/auth/password/reset")
@requires_two_step_verification("forgot-pass")
async def on_reset_password(request):
    """Reset the password of the account that completed two-step verification."""
    account = await reset_password(request, request.ctx.session.bearer)
    return json("Password reset!", account.json)


@app.post("api/test/auth/roles")
async def on_authorization(request):
    """Check if client is authorized with sufficient roles and permissions."""
    await check_roles(request, request.form.get("role"))
    if request.form.get("permissions-required"):
        await check_permissions(
            request, *request.form.get("permissions-required").split(", ")
        )
    return text("Account permitted!")


@app.post("api/test/auth/roles/assign")
@requires_authentication
async def on_role_assign(request):
    """Assign authenticated account a role."""
    await assign_role(
        request.form.get("name"),
        request.ctx.session.bearer,
        "Role used for testing.",
        *(
            request.form.get("permissions").split(", ")
            if request.form.get("permissions")
            else []
        ),
    )
    return text("Role assigned!")


@app.post("api/test/key")
@requires_authentication
async def on_api_key_creation(request):
    """Create an API key for the authenticated account with the key in the response."""
    api_key, key = await create_api_key(
        request,
        request.ctx.session.bearer,
        request.form.get("name"),
        *(
            request.form.get("permissions").split(", ")
            if request.form.get("permissions")
            else []
        ),
        expiration=(
            int(request.form.get("expiration"))
            if request.form.get("expiration")
            else None
        ),
    )
    return json("API key created!", {"key": key, "api_key": api_key.json})


@app.post("api/test/key/anon")
async def on_anonymous_api_key_creation(request):
    """Create an anonymous API key with the key in the response."""
    api_key, key = await create_api_key(
        request,
        None,
        request.form.get("name"),
        *(
            request.form.get("permissions").split(", ")
            if request.form.get("permissions")
            else []
        ),
    )
    return json("Anonymous API key created!", {"key": key, "api_key": api_key.json})


@app.post("api/test/key/anon/revoke")
async def on_anonymous_api_key_revoke(request):
    """Revoke an anonymous API key."""
    api_key = await revoke_api_key(request, None, request.form.get("id"))
    return json("Anonymous API key revoked!", api_key.json)


@app.get("api/test/key/associated")
@requires_authentication
async def on_get_associated_api_keys(request):
    """Retrieves API keys associated with logged in account."""
    api_keys = await ApiKey.get_associated(request.ctx.session.bearer)
    return json(
        "Associated API keys retrieved!", [api_key.json for api_key in api_keys]
    )


@app.post("api/test/key/revoke")
@requires_authentication
async def on_api_key_revoke(request):
    """Revoke an API key of the authenticated account."""
    api_key = await revoke_api_key(
        request, request.ctx.session.bearer, request.form.get("id")
    )
    return json("API key revoked!", api_key.json)


@app.post("api/test/key/revoke/all")
@requires_authentication
async def on_api_keys_revoke(request):
    """Revoke every API key of the authenticated account."""
    api_keys = await revoke_all_api_keys(request, request.ctx.session.bearer)
    return json("API keys revoked!", [api_key.json for api_key in api_keys])


@app.post("api/test/key/expire")
@requires_api_key
async def on_api_key_expire(request):
    """Expire client's API key."""
    request.ctx.api_key.expiration_date = datetime.datetime.now(datetime.UTC)
    await request.ctx.api_key.save(update_fields=["expiration_date"])
    return json("API key expired!", request.ctx.api_key.json)


@app.post("api/test/key/auth")
@requires_api_key
async def on_api_key_authenticate(request):
    """Authenticate client API key and account."""
    return json(
        "Authenticated!",
        {
            "bearer": (
                request.ctx.api_key.bearer.json
                if not request.ctx.api_key.anonymous
                else None
            ),
            "api_key": request.ctx.api_key.json,
        },
    )


@app.post("api/test/key/perms")
async def on_api_key_authorization(request):
    """Check if client API key is authorized with sufficient permissions."""
    await check_api_key_permissions(
        request, *request.form.get("permissions-required").split(", ")
    )
    return text("API key permitted!")


@app.post("api/test/account")
async def on_account_creation(request):
    """Quick account creation."""
    account = await Account.create(
        username=request.form.get("username"),
        email=request.form.get("email"),
        password=password_hasher.hash("password"),
        verified=True,
        disabled=False,
    )
    response = json("Account creation successful!", account.json)
    return response


@app.post("api/test/account/disable")
@requires_authentication
async def on_account_disable(request):
    """Disable the authenticated account."""
    await request.ctx.session.bearer.disable()
    return json("Account disabled!", request.ctx.session.bearer.json)


@app.post("api/test/account/delete")
@requires_authentication
async def on_account_delete(request):
    """Delete the authenticated account."""
    request.ctx.session.bearer.deleted = True
    await request.ctx.session.bearer.save(update_fields=["deleted"])
    return json("Account deleted!", request.ctx.session.bearer.json)


@app.post("api/test/account/lock/expire")
async def on_account_lock_expire(request):
    """Expire the lock placed on an account after too many failed logins."""
    account = await Account.get_via_email(request.form.get("email"))
    account.locked_until = datetime.datetime.now(datetime.UTC)
    await account.save(update_fields=["locked_until"])
    return json("Account lock expired!", account.json)


@app.get("api/test/oauth/stand-in/<provider>")
async def on_stand_in_oauth_request(request, provider):
    """OAuth request to a provider that requires no network."""
    return await oauth_redirect(stand_in_oauth[provider], "http://127.0.0.1/callback")


@app.get("api/test/oauth/stand-in/<provider>/callback")
async def on_stand_in_oauth_callback(request, provider):
    """OAuth callback from a provider that requires no network."""
    token_info, authentication_session = await oauth_callback(
        request, stand_in_oauth[provider], "http://127.0.0.1/callback"
    )
    response = json("OAuth successful.", authentication_session.bearer.json)
    oauth_encode(response, token_info)
    authentication_session.encode(response)
    return response


@app.get("api/test/oauth/stand-in/<provider>/token")
async def on_stand_in_oauth_token(request, provider):
    """OAuth token retrieval for a provider that requires no network."""
    token_info = await oauth_decode(request, stand_in_oauth[provider])
    return json("Access token retrieved!", {"expires_at": token_info["expires_at"]})


@app.post("api/test/oauth/stand-in/<provider>/revoke")
async def on_stand_in_oauth_revoke(request, provider):
    """OAuth token revocation for a provider that requires no network."""
    await oauth_revoke(request, stand_in_oauth[provider])
    return json("Access token revoked!", None)


@app.route("api/test/oauth", methods=["GET", "POST"])
async def on_oauth_request(request):
    """OAuth request."""
    return await oauth_redirect(
        google_oauth, "http://localhost:8000/api/test/oauth/callback"
    )


@app.get("api/test/oauth/callback")
async def on_oauth_callback(request):
    """OAuth callback."""
    token_info, authentication_session = await oauth_callback(
        request,
        google_oauth,
        "http://localhost:8000/api/test/oauth/callback",
    )
    response = json("OAuth successful.", authentication_session.json)
    oauth_encode(response, token_info)
    authentication_session.encode(response)
    return response


@app.get("api/test/oauth/token")
@requires_authentication
async def on_oauth_token(request):
    """OAuth token retrieval."""
    token_info = await oauth_decode(request, google_oauth)
    return json(
        "Access token retrieved!",
        {
            "expires_at": token_info["expires_at"],
            "auth_session": request.ctx.session.json,
        },
    )


@app.route("api/test/oauth/revoke", methods=["GET", "POST"])
async def on_oauth_revoke(request):
    """OAuth token revocation."""
    await oauth_revoke(request, google_oauth)
    return json("Access token revoked!", None)


@app.exception(SecurityError)
async def on_security_error(request, exception):
    """Handles security errors with correct response."""
    traceback.print_exc()
    return exception.json


config.SECRET = """
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAww3pEiUx6wMFawJNAHCI80Qj3eyrP6Yx3LNNluQZXMyZkd+6ugBN9e1hw7v2z2PwmJENhYrqbBHU4vHCHEEZjdZIQRqwriFpeeoqMA1
ecgwJz3fOuYo6WrUbS6pEyJ9vtjh5TaeZLzER+KIK2uvsjsQnFVt41hh3Xd+tR9p+QXT8aRep9hp4XLF87QlDVDrZIStfVn25+ZfSfKH+WYBUglZBmz/K6uW
41mSRuuH3Pu/lnPgGvsxtT7KE8dkbyrI+Tyg0pniOYdxBxgpu06S6LTC8Zou0U0SGd6uOMUHT86H8uxbDTa8CNiGI251QMHlkstd6FFYu5lJQcuppOm79iQI
DAQABAoIBAACRz1RBMmV9ruIFWtcNu24u1SBw8FAniW4SGuPBbxeg1KcmOlegx3IdkBhG7j9hBF5+S/3ZhGTGhYdglYcS2aSMK0Q6ofd4NDMk+bzlIdEZNTV
bTnlle1vBjVjxOoIP7aL6mC/HFO7T+SYqjIGkjsxYFHf1DFu0nHS5OA/rOoEt1SZA5DO0dCd1IjuPvKsvJIRErjnFuW6bs9K7XNpE2gHKvtvzVFRQC2F7AY7
b45cx6QZ08yCbToITRI59RzGgrpqIsJI0N5yT96DUALQDkAJz4XzhS8+bHoCDGeTPfJLq4xXcLrtFSk5Mhp4eIOPCI/fv3IO8JnSopgeP+y+NeFMCgYEA/rq
0R5v9JuxtcbXsFXua5KWoDojOvHkeP93F5eGSDu8iRo/4zhyHWGhZuMIuMARAOJ7tAyWxDTzoSILhC4+fF6WQJKiBIlLLGXFyJ9qgq2eN+Z/b9+k6PotQV9z
unmIN8vuCrtPBlVbOMrofGHG85zSDyDDDUXZoh7ko8tJ3nosCgYEAxAb/8E/fmEADxJZSFoqwlElXm6h7sfThrhjf12ENwBv7AvH8XsiNVQsIGnoVxeHQJ7U
0pROucD/iykf8I9+ou9ZBQyfoRJiOkzExeMWEyhmGyGmcNCZ1kKK/RZu6Bks/EoqnpVH9bUjjAwSXeFRZE3zfsAclQr3BYjqFjQzuSrsCgYEA7RhLBPwkPT6
C//wcqkJKgdfO/PhJtRPnG/sIYFf84vmiJZuMMgxLzfYSzO2wn/DU9d63LN7AVVoDurpXTbN4mUH5UKWmzJPThvMZFg9gzSmt9FLfI3lqRRzWw3FYiQMriKa
hlKh03tPVSVID73SuJ2Wx43u/0OstkGa/voQ34tECgYA+G2mjnerdtgp7kpTXh4GCueoD61GlhEyseD0TZDCTGUpiGIE5FpmQxDoBCYU0eOMWcZcIZj/yWIt
mQ4BjbU1slel/eXlhomQpxoBCH3J/Ba9qd+uBql29QZMQXtKFg/mryjprapq8sUcbgazr9u1x+zJz9w+bIbvPf3MoyVwGWQKBgQDXKMG9fV+/61imgsOZTyd
2ld8MnIWAeUGgk5e6P+niAOPGFSPue3FgGvLURiJtuu05dM9U9pQhtGVrCwHcT9Yixiwpnyw31DQp3uU91DhrtHyRIf3H/ywrWLwY4Z+TsktW6UPoe2cyGbN
1G1CHHo/vq8zPNkVWmhciIUeHR3YJbw==
-----END RSA PRIVATE KEY-----
"""
config.PUBLIC_SECRET = """
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAww3pEiUx6wMFawJNAHCI80Qj3eyrP6Yx3LNNluQZXMyZkd+6ugBN9e1hw7v2z2PwmJENhYrqbBHU
4vHCHEEZjdZIQRqwriFpeeoqMA1ecgwJz3fOuYo6WrUbS6pEyJ9vtjh5TaeZLzER+KIK2uvsjsQnFVt41hh3Xd+tR9p+QXT8aRep9hp4XLF87QlDVDrZIStf
Vn25+ZfSfKH+WYBUglZBmz/K6uW41mSRuuH3Pu/lnPgGvsxtT7KE8dkbyrI+Tyg0pniOYdxBxgpu06S6LTC8Zou0U0SGd6uOMUHT86H8uxbDTa8CNiGI251Q
MHlkstd6FFYu5lJQcuppOm79iQIDAQAB
-----END PUBLIC KEY-----
"""
config.INITIAL_ADMIN_EMAIL = "admin@login.test"
config.INITIAL_ADMIN_PASSWORD = "T3st!Adm1n"
config.SESSION_ENCODING_ALGORITHM = "RS256"
config.ALLOW_LOGIN_WITH_USERNAME = True
config.SESSION_SECURE = False
register_tortoise(
    app,
    db_url=config.TEST_DATABASE_URL,
    modules={"models": ["sanic_security.models"]},
)


@app.before_server_start
async def generate_schemas(app, loop):
    """Schemas are generated here as register_tortoise only does so from a main process, which the tests run without."""
    await Tortoise.generate_schemas()


initialize_security(app, True)
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, workers=1, debug=True)
