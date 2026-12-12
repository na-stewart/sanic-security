import json
import os
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import TestCase

import httpx
import jwt

import sanic_security
from sanic_security.configuration import Config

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


class TestServer:
    """
    Runs the test Sanic instance (test/server.py) in its own process, so tests require nothing to be started
    beforehand and every run begins with an empty database.

    Args:
        setup (str): Python executed after the test Sanic instance is imported and before it is run, used to alter configuration.
        application (str): Python that defines the Sanic instance being run as app, in place of the test Sanic instance.
        **environment (str): Environment variables the process is run with.
    """

    def __init__(self, setup: str = "", application: str = None, **environment: str):
        with socket.socket() as available:
            available.bind(("127.0.0.1", 0))
            self.port = available.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        # Dedented so that the Python passed in can be indented along with the code around it.
        self.setup = textwrap.dedent(setup)
        self.application = textwrap.dedent(
            application or "from sanic_security.test.server import app, config"
        )
        self.environment = environment
        self.process = None
        self.log = None

    def start(self, timeout: int = 60):
        """
        Starts the process and waits until it responds.

        Args:
            timeout (int): The amount of seconds to wait.

        Raises:
            RuntimeError
        """
        root = os.path.dirname(
            os.path.dirname(os.path.abspath(sanic_security.__file__))
        )
        self.log = tempfile.TemporaryFile()
        self.process = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import os, sys, traceback\n"
                f"{self.application}\n"
                "from sanic_security.configuration import DEFAULT_CONFIG\n"
                f"{self.setup}\n"
                "try:\n"
                f"    app.run(host='127.0.0.1', port={self.port}, single_process=True)\n"
                "except BaseException:\n"
                "    traceback.print_exc()\n"
                "finally:\n"
                # Exits even if a failed startup left the database connection open, which would otherwise hang.
                "    sys.stdout.flush()\n"
                "    sys.stderr.flush()\n"
                "    os._exit(0)\n",
            ],
            cwd=root,  # Captcha font and voice library paths are relative to the repository.
            env={
                "SANIC_SECURITY_TEST_DATABASE_URL": "sqlite://:memory:",
                **os.environ,
                **self.environment,
                "PYTHONPATH": os.pathsep.join(
                    filter(None, [root, os.environ.get("PYTHONPATH")])
                ),
            },
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + timeout
        while self.process.poll() is None and time.monotonic() < deadline:
            try:
                httpx.get(self.url, timeout=1)
                return self
            except httpx.TransportError:
                time.sleep(0.1)
        output = self.stop()
        raise RuntimeError(f"Test Sanic instance did not start.\n{output}")

    def stop(self) -> str:
        """
        Stops the process.

        Returns:
            output
        """
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.log.seek(0)
        output = self.log.read().decode(errors="replace")
        self.log.close()
        return output


server: TestServer = None


def setUpModule():
    global server
    server = TestServer().start()


def tearDownModule():
    server.stop()


def url(path: str) -> str:
    """
    Address of an endpoint on the test Sanic instance.

    Args:
        path (str): Path of the endpoint.

    Returns:
        url
    """
    return f"{server.url}/{path}"


def data_of(response: httpx.Response):
    """
    Data of a response from the test Sanic instance, which is the name of the error raised if one was.

    Args:
        response (Response): Response from the test Sanic instance.

    Returns:
        data
    """
    return json.loads(response.text)["data"]


class RegistrationTest(TestCase):
    """Registration tests."""

    def setUp(self):
        self.client = httpx.Client()

    def tearDown(self):
        self.client.close()

    def register(
        self,
        email: str,
        username: str,
        disabled: bool,
        verified: bool,
        phone: str = None,
    ):
        registration_response = self.client.post(
            url("api/test/auth/register"),
            data={
                "username": username,
                "email": email,
                "password": "Pas$word1",
                "disabled": disabled,
                "verified": verified,
                "phone": phone,
            },
        )
        return registration_response

    def test_registration(self):
        """Account registration and login."""
        registration_response = self.register(
            "account_registration@register.test",
            "account_registration",
            False,
            True,
            "6172818371",
        )
        assert registration_response.status_code == 200, registration_response.text
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("account_registration@register.test", "Pas$word1"),
        )
        assert login_response.status_code == 200, login_response.text

    def test_invalid_registration(self):
        """Registration with an intentionally invalid email, username, and phone."""
        invalid_email_registration_response = self.register(
            "invalid_register.test", "invalid_register", False, True
        )
        assert (
            invalid_email_registration_response.status_code == 400
        ), invalid_email_registration_response.text
        invalid_phone_registration_response = self.register(
            "invalidnum@register.test", "invalid_num", False, True, phone="617261746"
        )
        assert (
            invalid_phone_registration_response.status_code == 400
        ), invalid_phone_registration_response.text
        too_many_characters_registration_response = self.register(
            "too_long_user@register.test",
            "this_username_is_too_long_to_be_registered_with",
            False,
            True,
        )
        assert (
            too_many_characters_registration_response.status_code == 400
        ), too_many_characters_registration_response.text
        for weak_password in ("A1!", "longenoughbutweak", ""):
            weak_password_registration_response = self.client.post(
                url("api/test/auth/register"),
                data={
                    "username": "weak_password",
                    "email": "weak_password@register.test",
                    "password": weak_password,
                    "verified": True,
                },
            )
            assert (
                weak_password_registration_response.status_code == 400
            ), weak_password_registration_response.text
        missing_email_registration_response = self.client.post(
            url("api/test/auth/register"),
            data={"username": "missing_email", "password": "Pas$word1"},
        )
        assert (
            missing_email_registration_response.status_code == 400
        ), missing_email_registration_response.text

    def test_registration_param_overrides(self):
        """Values passed into the registration method are used in place of those in the form."""
        registration_response = self.client.post(
            url("api/test/auth/register"),
            params={
                "email": "override@register.test",
                "username": "override",
                "password": "Pas$word1",
                "phone": "6172818372",
            },
            data={
                "email": "invalid_email",
                "username": "this_username_is_too_long_to_be_registered_with",
                "password": "weak",
                "phone": "invalid",
                "verified": True,
            },
        )
        assert registration_response.status_code == 200, registration_response.text
        account = data_of(registration_response)
        assert account["email"] == "override@register.test", account
        assert account["username"] == "override", account
        assert account["phone"] == "6172818372", account
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("override@register.test", "Pas$word1"),
        )
        assert login_response.status_code == 200, login_response.text

    def test_registration_disabled(self):
        """Registration and login with a disabled account."""
        registration_response = self.register(
            "disabled@register.test", "disabled", True, True
        )
        assert registration_response.status_code == 200, registration_response.text
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("disabled@register.test", "Pas$word1"),
        )
        assert "DisabledError" in login_response.text, login_response.text

    def test_registration_unverified(self):
        """Registration and login with an unverified account."""
        registration_response = self.register(
            "unverified@register.test", "unverified", False, False
        )
        assert registration_response.status_code == 200, registration_response.text
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("unverified@register.test", "Pas$word1"),
        )
        assert "UnverifiedError" in login_response.text, login_response.text

    def test_registration_unverified_disabled(self):
        """Registration and login with an unverified and disabled account."""
        registration_response = self.register(
            "unverified_disabled@register.test", "unverified_disabled", True, False
        )
        assert registration_response.status_code == 200, registration_response.text
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("unverified_disabled@register.test", "Pas$word1"),
        )
        assert "UnverifiedError" in login_response.text, login_response.text


class LoginTest(TestCase):
    """Login tests."""

    def setUp(self):
        self.client = httpx.Client()

    def tearDown(self):
        self.client.close()

    def test_login(self):
        """Login with an email and password."""
        self.client.post(
            url("api/test/account"),
            data={"email": "email_pass@login.test", "username": "email_pass"},
        )
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("email_pass@login.test", "password"),
        )
        assert login_response.status_code == 200, login_response.text
        authenticate_response = self.client.post(
            url("api/test/auth"),
        )
        assert authenticate_response.status_code == 200, authenticate_response.text

    def test_login_with_username(self):
        """Login with a username instead of an email and password."""
        self.client.post(
            url("api/test/account"),
            data={"email": "user_pass@login.test", "username": "user_pass"},
        )
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("user_pass", "password"),
        )
        assert login_response.status_code == 200, login_response.text
        authenticate_response = self.client.post(
            url("api/test/auth"),
        )
        assert authenticate_response.status_code == 200, authenticate_response.text

    def test_invalid_login(self):
        """Login with an intentionally incorrect password and into a non-existent account."""
        self.client.post(
            url("api/test/account"),
            data={"email": "incorrect_pass@login.test", "username": "incorrect_pass"},
        )
        incorrect_password_login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("incorrect_pass@login.test", "incorrect_password"),
        )
        assert (
            incorrect_password_login_response.status_code == 401
        ), incorrect_password_login_response.text
        unavailable_account_login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("unavailable@login.test", "password"),
        )
        # Indistinguishable from an incorrect password so that existing accounts cannot be discovered.
        assert (
            unavailable_account_login_response.status_code == 401
        ), unavailable_account_login_response.text
        assert (
            unavailable_account_login_response.text
            == incorrect_password_login_response.text
        ), unavailable_account_login_response.text

    def test_malformed_login(self):
        """Login with malformed authorization headers is rejected rather than causing a server error."""
        for authorization in (
            "Basic",
            "Bearer token",
            "Basic !!!",
            "Basic bm9jb2xvbg==",
        ):
            malformed_login_response = self.client.post(
                url("api/test/auth/login"),
                headers={"Authorization": authorization},
            )
            assert (
                malformed_login_response.status_code == 400
            ), malformed_login_response.text

    def test_login_with_colon_in_password(self):
        """Login with a password containing the character that separates credentials."""
        registration_response = self.client.post(
            url("api/test/auth/register"),
            data={
                "username": "colon_password",
                "email": "colon_password@login.test",
                "password": "Pa:s$:word1",
                "verified": True,
            },
        )
        assert registration_response.status_code == 200, registration_response.text
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("colon_password@login.test", "Pa:s$:word1"),
        )
        assert login_response.status_code == 200, login_response.text

    def test_login_lockout(self):
        """Account is locked after too many failed logins, even when the correct password follows."""
        self.client.post(
            url("api/test/account"),
            data={"email": "lockout@login.test", "username": "lockout"},
        )
        for _ in range(4):
            failed_login_response = self.client.post(
                url("api/test/auth/login"),
                auth=("lockout@login.test", "incorrect_password"),
            )
            assert failed_login_response.status_code == 401, failed_login_response.text
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("lockout@login.test", "password"),
        )
        assert login_response.status_code == 200, login_response.text  # Count resets.
        for _ in range(5):
            failed_login_response = self.client.post(
                url("api/test/auth/login"),
                auth=("lockout@login.test", "incorrect_password"),
            )
            assert failed_login_response.status_code == 401, failed_login_response.text
        locked_login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("lockout@login.test", "password"),
        )
        assert locked_login_response.status_code == 429, locked_login_response.text
        self.client.post(
            url("api/test/account/lock/expire"), data={"email": "lockout@login.test"}
        )
        unlocked_login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("lockout@login.test", "password"),
        )
        assert unlocked_login_response.status_code == 200, unlocked_login_response.text

    def test_invalid_session_token(self):
        """Session tokens that are forged, malformed, or signed with another algorithm are rejected."""
        for token in (
            "not-a-token",
            jwt.encode(
                {"id": "forged"},
                "a-secret-of-sufficient-length-for-hs512-signing!" * 2,
                "HS512",
            ),
            jwt.encode(
                {"id": "forged"}, "a-secret-of-sufficient-length-for-hs256!", "HS256"
            ),
        ):
            with httpx.Client(cookies={"tkn_authent": token}) as forged_client:
                authenticate_response = forged_client.post(url("api/test/auth"))
                assert (
                    authenticate_response.status_code == 401
                ), authenticate_response.text

    def test_logout(self):
        """Logout of logged in account and attempt to authenticate."""
        self.client.post(
            url("api/test/account"),
            data={"email": "logout@login.test", "username": "logout"},
        )
        self.client.post(
            url("api/test/auth/login"),
            auth=("logout@login.test", "password"),
        )
        logout_response = self.client.post(url("api/test/auth/logout"))
        assert logout_response.status_code == 200, logout_response.text
        authenticate_response = self.client.post(
            url("api/test/auth"),
        )
        assert authenticate_response.status_code == 401, authenticate_response.text

    def test_ip_recognition(self):
        """Session is only usable from an ip address the account has an active session from."""
        home, office = {"X-Real-IP": "10.0.0.1"}, {"X-Real-IP": "10.0.0.2"}
        self.client.post(
            url("api/test/account"),
            data={"email": "ip@login.test", "username": "ip_recognition"},
        )

        def login(client: httpx.Client, headers: dict) -> None:
            login_response = client.post(
                url("api/test/auth/login"),
                auth=("ip@login.test", "password"),
                headers=headers,
            )
            assert login_response.status_code == 200, login_response.text

        login(self.client, home)
        recognized_response = self.client.post(url("api/test/auth"), headers=home)
        assert recognized_response.status_code == 200, recognized_response.text
        unrecognized_response = self.client.post(url("api/test/auth"), headers=office)
        assert unrecognized_response.status_code == 401, unrecognized_response.text
        assert data_of(unrecognized_response) == "DeactivatedError"
        deactivated_response = self.client.post(url("api/test/auth"), headers=home)
        assert deactivated_response.status_code == 401, deactivated_response.text
        # Recognized once the account has an active session from the ip address, even if it is another session.
        login(self.client, home)
        with httpx.Client() as office_client:
            login(office_client, office)
        recognized_response = self.client.post(url("api/test/auth"), headers=office)
        assert recognized_response.status_code == 200, recognized_response.text

    def test_change_password(self):
        """Password change requires the current password and logs out every other session of the account."""
        self.client.post(
            url("api/test/account"),
            data={"email": "change@login.test", "username": "change_password"},
        )
        credentials = ("change@login.test", "password")
        with httpx.Client() as other_client:
            for client in (self.client, other_client):
                login_response = client.post(
                    url("api/test/auth/login"), auth=credentials
                )
                assert login_response.status_code == 200, login_response.text
            for data, status_code in (
                ({"current-password": "incorrect", "password": "N3w!Passw0rd"}, 401),
                ({"password": "N3w!Passw0rd"}, 401),
                ({"current-password": "password", "password": "weak"}, 400),
                ({"current-password": "password", "password": "password"}, 400),
                ({"current-password": "password", "password": "N3w!Passw0rd"}, 200),
            ):
                change_response = self.client.post(
                    url("api/test/auth/password"), data=data
                )
                assert change_response.status_code == status_code, (
                    data,
                    change_response.text,
                )
            unchanged_response = self.client.post(
                url("api/test/auth/password"),
                data={"current-password": "N3w!Passw0rd", "password": "N3w!Passw0rd"},
            )
            assert unchanged_response.status_code == 400, unchanged_response.text
            assert "differ" in unchanged_response.text, unchanged_response.text
            authenticate_response = self.client.post(url("api/test/auth"))
            assert authenticate_response.status_code == 200, authenticate_response.text
            other_authenticate_response = other_client.post(url("api/test/auth"))
            assert (
                other_authenticate_response.status_code == 401
            ), other_authenticate_response.text
            old_login_response = other_client.post(
                url("api/test/auth/login"), auth=credentials
            )
            assert old_login_response.status_code == 401, old_login_response.text
            new_login_response = other_client.post(
                url("api/test/auth/login"),
                auth=("change@login.test", "N3w!Passw0rd"),
            )
            assert new_login_response.status_code == 200, new_login_response.text

    def test_reset_password(self):
        """Password reset after two-step verification unlocks the account and logs out every session of it."""
        self.client.post(
            url("api/test/account"),
            data={"email": "reset@login.test", "username": "reset_password"},
        )
        login_response = self.client.post(
            url("api/test/auth/login"), auth=("reset@login.test", "password")
        )
        assert login_response.status_code == 200, login_response.text
        with httpx.Client() as other_client:
            for _ in range(5):
                other_client.post(
                    url("api/test/auth/login"), auth=("reset@login.test", "incorrect")
                )
            locked_login_response = other_client.post(
                url("api/test/auth/login"), auth=("reset@login.test", "password")
            )
            assert locked_login_response.status_code == 429, locked_login_response
            unverified_reset_response = other_client.post(
                url("api/test/auth/password/reset"),
                data={"password": "N3w!Passw0rd"},
            )
            assert (
                unverified_reset_response.status_code == 401
            ), unverified_reset_response.text
            two_step_request_response = other_client.post(
                url("api/test/two-step/request"), data={"email": "reset@login.test"}
            )
            assert two_step_request_response.status_code == 200
            reset_response = other_client.post(
                url("api/test/auth/password/reset"),
                data={
                    "code": data_of(two_step_request_response),
                    "password": "N3w!Passw0rd",
                },
            )
            assert reset_response.status_code == 200, reset_response.text
            new_login_response = other_client.post(
                url("api/test/auth/login"),
                auth=("reset@login.test", "N3w!Passw0rd"),
            )
            assert new_login_response.status_code == 200, new_login_response.text
        authenticate_response = self.client.post(url("api/test/auth"))
        assert authenticate_response.status_code == 401, authenticate_response.text

    def test_initial_admin_login(self):
        """Initial admin account login and authorization."""
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("admin@login.test", "T3st!Adm1n"),
        )
        assert login_response.status_code == 200, login_response.text
        permitted_authorization_response = self.client.post(
            url("api/test/auth/roles"),
            data={
                "role": "Root",
                "permissions-required": ["perm1:create,add", "perm2:*"],
            },
        )
        assert (
            permitted_authorization_response.status_code == 200
        ), permitted_authorization_response.text

    def test_two_factor_login(self):
        """Test login with two-factor authentication requirement."""
        self.client.post(
            url("api/test/account"),
            data={"email": "two-factor@login.test", "username": "two-factor"},
        )
        login_response = self.client.post(
            url("api/test/auth/login?two-factor-authentication=true"),
            auth=("two-factor@login.test", "password"),
        )
        assert login_response.status_code == 200, login_response.text
        authentication_invalid_response = self.client.post(
            url("api/test/auth"),
        )
        assert (
            authentication_invalid_response.status_code == 401
        ), authentication_invalid_response.text
        two_factor_authentication_attempt_response = self.client.post(
            url("api/test/auth/validate-2fa"),
            data={"code": json.loads(login_response.text)["data"]},
        )
        assert (
            two_factor_authentication_attempt_response.status_code == 200
        ), two_factor_authentication_attempt_response.text
        authenticate_response = self.client.post(
            url("api/test/auth"),
        )
        assert authenticate_response.status_code == 200, authenticate_response.text

    def test_two_factor_login_with_code_of_another_account(self):
        """Second factor cannot be fulfilled with the two-step session of another account."""
        clients = {}
        for name in ("two_factor_own", "two_factor_other"):
            clients[name] = httpx.Client()
            clients[name].post(
                url("api/test/account"),
                data={"email": f"{name}@login.test", "username": name},
            )
            login_response = clients[name].post(
                url("api/test/auth/login?two-factor-authentication=true"),
                auth=(f"{name}@login.test", "password"),
            )
            assert login_response.status_code == 200, login_response.text
            clients[name].code = data_of(login_response)
        own, other = clients["two_factor_own"], clients["two_factor_other"]
        with httpx.Client(
            cookies={
                "tkn_authent": own.cookies.get("tkn_authent"),
                "tkn_twostep": other.cookies.get("tkn_twostep"),
            }
        ) as mixed_client:
            mixed_response = mixed_client.post(
                url("api/test/auth/validate-2fa"), data={"code": other.code}
            )
            assert mixed_response.status_code == 401, mixed_response.text
            assert data_of(mixed_response) == "ChallengeError"
        own_response = own.post(
            url("api/test/auth/validate-2fa"), data={"code": own.code}
        )
        assert own_response.status_code == 200, own_response.text
        own.close()
        other.close()

    def test_anonymous_login(self):
        """Test login of anonymous user."""
        anon_login_response = self.client.post(url("api/test/auth/login/anon"))
        assert anon_login_response.status_code == 200, anon_login_response.text
        authenticate_response = self.client.post(
            url("api/test/auth"),
        )
        assert authenticate_response.status_code == 200, authenticate_response.text
        logout_response = self.client.post(url("api/test/auth/logout"))
        assert logout_response.status_code == 200, logout_response.text


class VerificationTest(TestCase):
    """Two-step verification and captcha tests."""

    def setUp(self):
        self.client = httpx.Client()

    def tearDown(self):
        self.client.close()

    def test_captcha(self):
        """Captcha request and attempt."""
        captcha_request_response = self.client.get(url("api/test/capt/request"))
        assert (
            captcha_request_response.status_code == 200
        ), captcha_request_response.text
        captcha_image_response = self.client.get(url("api/test/capt/image"))
        assert captcha_image_response.status_code == 200, captcha_image_response.text
        captcha_attempt_response = self.client.post(
            url("api/test/capt"),
            data={"captcha": json.loads(captcha_request_response.text)["data"]},
        )
        assert (
            captcha_attempt_response.status_code == 200
        ), captcha_attempt_response.text

    def test_two_step_verification(self):
        """Two-step verification request and attempt."""
        self.client.post(
            url("api/test/account"),
            data={"email": "two_step@verification.test", "username": "two_step"},
        )
        two_step_verification_request_response = self.client.post(
            url("api/test/two-step/request"),
            data={"email": "two_step@verification.test"},
        )
        assert (
            two_step_verification_request_response.status_code == 200
        ), two_step_verification_request_response.text
        two_step_verification_invalid_attempt_response = self.client.post(
            url("api/test/two-step"),
            data={"code": "123xyz"},
        )
        assert (
            two_step_verification_invalid_attempt_response.status_code == 401
        ), two_step_verification_invalid_attempt_response.text
        two_step_verification_no_email_request_response = self.client.post(
            url("api/test/two-step/request"),
        )
        assert (
            two_step_verification_no_email_request_response.status_code == 200
        ), two_step_verification_no_email_request_response.text
        two_step_verification_attempt_response = self.client.post(
            url("api/test/two-step"),
            data={
                "code": json.loads(
                    two_step_verification_no_email_request_response.text
                )["data"]
            },
        )
        assert (
            two_step_verification_attempt_response.status_code == 200
        ), two_step_verification_attempt_response.text
        with httpx.Client() as sessionless_client:
            no_email_request_response = sessionless_client.post(
                url("api/test/two-step/request")
            )
            assert (
                no_email_request_response.status_code == 400
            ), no_email_request_response.text

    def test_captcha_attempts(self):
        """Captcha can no longer be attempted once the maximum amount of attempts is reached."""
        captcha_request_response = self.client.get(url("api/test/capt/request"))
        assert captcha_request_response.status_code == 200, captcha_request_response
        attempts = [
            data_of(self.client.post(url("api/test/capt"), data={"captcha": "!!!!!!"}))
            for _ in range(3)
        ]
        assert attempts == [
            "ChallengeError",
            "ChallengeError",
            "MaxedOutChallengeError",
        ], attempts
        captcha_attempt_response = self.client.post(
            url("api/test/capt"),
            data={"captcha": data_of(captcha_request_response)},
        )
        assert captcha_attempt_response.status_code == 401, captcha_attempt_response

    def test_two_step_verification_attempts(self):
        """Two-step verification can no longer be attempted once the maximum amount of attempts is reached."""
        self.client.post(
            url("api/test/account"),
            data={"email": "attempts@verification.test", "username": "attempts"},
        )
        two_step_request_response = self.client.post(
            url("api/test/two-step/request"),
            data={"email": "attempts@verification.test"},
        )
        assert two_step_request_response.status_code == 200, two_step_request_response
        attempts = [
            data_of(self.client.post(url("api/test/two-step"), data={"code": "!!!!!!"}))
            for _ in range(3)
        ]
        assert attempts == [
            "ChallengeError",
            "ChallengeError",
            "MaxedOutChallengeError",
        ], attempts
        two_step_attempt_response = self.client.post(
            url("api/test/two-step"),
            data={"code": data_of(two_step_request_response)},
        )
        assert two_step_attempt_response.status_code == 401, two_step_attempt_response

    def test_account_verification(self):
        """Account registration and verification process with successful login."""
        registration_response = self.client.post(
            url("api/test/auth/register"),
            data={
                "username": "account_verification",
                "email": "account_verification@verification.test",
                "password": "Pa$sword1",
                "disabled": False,
                "verified": False,
            },
        )
        assert registration_response.status_code == 200, registration_response.text
        verify_account_response = self.client.post(
            url("api/test/auth/verify"),
            data={"code": json.loads(registration_response.text)["data"]},
        )
        assert verify_account_response.status_code == 200, verify_account_response.text


class AuthorizationTest(TestCase):
    """Role and permissions based authorization tests."""

    def setUp(self):
        self.client = httpx.Client()

    def tearDown(self):
        self.client.close()

    def test_permissions_authorization(self):
        """Authorization with permissions."""
        self.client.post(
            url("api/test/account"),
            data={"email": "permissions@authorization.test", "username": "permissions"},
        )
        self.client.post(
            url("api/test/auth/login"),
            auth=("permissions@authorization.test", "password"),
        )
        self.client.post(
            url("api/test/auth/roles/assign"),
            data={
                "name": "AuthTestPerms",
                "permissions": "perm1:create,update, perm2:delete,retrieve, perm3:*",
            },
        )
        permitted_authorization_response = self.client.post(
            url("api/test/auth/roles"),
            data={
                "role": "AuthTestPerms",
                "permissions-required": "perm1:create,update, perm3:retrieve",
            },
        )
        assert (
            permitted_authorization_response.status_code == 200
        ), permitted_authorization_response.text
        permitted_authorization_response = self.client.post(
            url("api/test/auth/roles"),
            data={
                "role": "AuthTestPerms",
                "permissions-required": "perm1:retrieve, perm2:delete",
            },
        )
        assert (
            permitted_authorization_response.status_code == 200
        ), permitted_authorization_response.text

        prohibited_authorization_response = self.client.post(
            url("api/test/auth/roles"),
            data={
                "role": "AuthTestPerms",
                "permissions-required": "perm1:create,retrieve",
            },
        )
        assert (
            prohibited_authorization_response.status_code == 403
        ), prohibited_authorization_response.text
        prohibited_authorization_response = self.client.post(
            url("api/test/auth/roles"),
            data={
                "role": "AuthTestPerms",
                "permissions-required": "perm1:delete, perm2:create",
            },
        )
        assert (
            prohibited_authorization_response.status_code == 403
        ), prohibited_authorization_response.text

    def test_roles_authorization(self):
        """Authorization with roles."""
        self.client.post(
            url("api/test/account"),
            data={"email": "roles@authorization.test", "username": "roles"},
        )
        self.client.post(
            url("api/test/auth/login"),
            auth=("roles@authorization.test", "password"),
        )
        self.client.post(
            url("api/test/auth/roles/assign"),
            data={"name": "AuthTestRole"},
        )
        permitted_authorization_response = self.client.post(
            url("api/test/auth/roles"),
            data={
                "role": "AuthTestRole",
            },
        )
        assert (
            permitted_authorization_response.status_code == 200
        ), permitted_authorization_response.text
        prohibited_authorization_response = self.client.post(
            url("api/test/auth/roles"),
            data={"role": "InvalidRole"},
        )
        assert (
            prohibited_authorization_response.status_code == 403
        ), prohibited_authorization_response.text

    def test_anonymous_authorization(self):
        """Authorization with anonymous client."""
        anon_login_response = self.client.post(url("api/test/auth/login/anon"))
        assert anon_login_response.status_code == 200, anon_login_response.text
        authenticate_response = self.client.post(
            url("api/test/auth"),
        )
        assert authenticate_response.status_code == 200, authenticate_response.text
        prohibited_authorization_response = self.client.post(
            url("api/test/auth/roles"),
            data={"role": "AuthTestPerms"},
        )
        assert (
            prohibited_authorization_response.status_code == 403
        ), prohibited_authorization_response.text


class OAuthTest(TestCase):
    """OAuth tests, utilizing providers that require no network."""

    def setUp(self):
        self.client = httpx.Client()

    def tearDown(self):
        self.client.close()

    def authorize(
        self, client: httpx.Client, provider: str, provider_id: str, email: str
    ) -> httpx.Response:
        redirect_response = client.get(url(f"api/test/oauth/stand-in/{provider}"))
        assert redirect_response.status_code == 302, redirect_response.text
        return client.get(
            url(f"api/test/oauth/stand-in/{provider}/callback"),
            params={
                "code": f"{provider_id}|{email}",
                "state": client.cookies.get("tkn_oauth_state"),
            },
        )

    def test_oauth_state(self):
        """OAuth redirect issues a state that the callback requires before contacting the provider."""
        redirect_response = self.client.get(url("api/test/oauth"))
        assert redirect_response.status_code == 302, redirect_response.text
        state = self.client.cookies.get("tkn_oauth_state")
        assert state and f"state={state}" in redirect_response.headers["location"]
        mismatched_callback_response = self.client.get(
            url("api/test/oauth/callback"),
            params={"code": "code", "state": "mismatched"},
        )
        assert (
            mismatched_callback_response.status_code == 401
        ), mismatched_callback_response.text
        assert "state" in mismatched_callback_response.text
        with httpx.Client() as stateless_client:
            stateless_callback_response = stateless_client.get(
                url("api/test/oauth/callback"),
                params={"code": "code", "state": state},
            )
            assert (
                stateless_callback_response.status_code == 401
            ), stateless_callback_response.text

    def test_oauth_login(self):
        """Account is created on the first OAuth login and logged into on those after."""
        callback_response = self.authorize(
            self.client, "first", "1001", "OAuth.Login@oauth.test"
        )
        assert callback_response.status_code == 200, callback_response.text
        account = data_of(callback_response)
        assert account["email"] == "oauth.login@oauth.test", account
        assert account["username"] == "oauth.login", account
        assert account["verified"], account
        assert not self.client.cookies.get("tkn_oauth_state")
        authenticate_response = self.client.post(url("api/test/auth"))
        assert authenticate_response.status_code == 200, authenticate_response.text
        with httpx.Client() as returning_client:
            returning_response = self.authorize(
                returning_client, "first", "1001", "OAuth.Login@oauth.test"
            )
            assert returning_response.status_code == 200, returning_response.text
            assert data_of(returning_response)["id"] == account["id"]

    def test_oauth_token(self):
        """Access token is stored encrypted and can be retrieved by the server."""
        callback_response = self.authorize(
            self.client, "first", "1002", "token@oauth.test"
        )
        assert callback_response.status_code == 200, callback_response.text
        cookie = self.client.cookies.get("tkn_oauth")
        assert cookie and "1002" not in cookie and "token@oauth.test" not in cookie
        try:
            jwt.decode(cookie, options={"verify_signature": False})
            assert False, "Access token is readable."
        except jwt.InvalidTokenError:
            pass
        token_response = self.client.get(url("api/test/oauth/stand-in/first/token"))
        assert token_response.status_code == 200, token_response.text
        with httpx.Client(cookies={"tkn_oauth": cookie[:-4] + "AAAA"}) as forged_client:
            forged_response = forged_client.get(
                url("api/test/oauth/stand-in/first/token")
            )
            assert forged_response.status_code == 400, forged_response.text
        revoke_response = self.client.post(url("api/test/oauth/stand-in/first/revoke"))
        assert revoke_response.status_code == 200, revoke_response.text
        assert not self.client.cookies.get("tkn_oauth")

    def test_oauth_token_refresh(self):
        """Expired access token is refreshed and stored when retrieved."""
        callback_response = self.authorize(
            self.client, "first", "1010", "refresh@oauth.test|expired"
        )
        assert callback_response.status_code == 200, callback_response.text
        expired_cookie = self.client.cookies.get("tkn_oauth")
        token_response = self.client.get(url("api/test/oauth/stand-in/first/token"))
        assert token_response.status_code == 200, token_response.text
        refreshed_cookie = self.client.cookies.get("tkn_oauth")
        assert refreshed_cookie and refreshed_cookie != expired_cookie
        assert data_of(token_response)["expires_at"] > time.time()
        token_response = self.client.get(url("api/test/oauth/stand-in/first/token"))
        assert token_response.status_code == 200, token_response.text
        assert self.client.cookies.get("tkn_oauth") == refreshed_cookie

    def test_oauth_providers(self):
        """The same identifier issued by two different providers belongs to two different accounts."""
        first_response = self.authorize(
            self.client, "first", "1003", "first_provider@oauth.test"
        )
        assert first_response.status_code == 200, first_response.text
        with httpx.Client() as second_client:
            second_response = self.authorize(
                second_client, "second", "1003", "second_provider@oauth.test"
            )
            assert second_response.status_code == 200, second_response.text
            assert data_of(first_response)["id"] != data_of(second_response)["id"]
        with httpx.Client() as unlinked_client:
            # An existing account is not logged into by a provider it was not created with.
            unlinked_response = self.authorize(
                unlinked_client, "second", "1004", "first_provider@oauth.test"
            )
            assert unlinked_response.status_code == 409, unlinked_response.text

    def test_oauth_username(self):
        """Username derived from the email is kept unique and within its maximum length."""
        usernames = []
        for provider_id, email in (
            ("1005", "collision@oauth.test"),
            ("1006", "collision@other.test"),
            ("1007", f"{'long' * 10}@oauth.test"),
        ):
            with httpx.Client() as client:
                callback_response = self.authorize(client, "first", provider_id, email)
                assert callback_response.status_code == 200, callback_response.text
                usernames.append(data_of(callback_response)["username"])
        assert usernames[0] == "collision", usernames
        assert usernames[1].startswith("collision_"), usernames
        assert len(usernames[2]) == 32, usernames

    def test_oauth_change_password(self):
        """Account created via OAuth has no password to change."""
        callback_response = self.authorize(
            self.client, "first", "1009", "passwordless@oauth.test"
        )
        assert callback_response.status_code == 200, callback_response.text
        change_response = self.client.post(
            url("api/test/auth/password"),
            data={"current-password": "", "password": "N3w!Passw0rd"},
        )
        assert change_response.status_code == 400, change_response.text

    def test_oauth_without_email(self):
        """OAuth login is rejected if the provider does not provide an email."""
        callback_response = self.authorize(self.client, "first", "1008", "")
        assert callback_response.status_code == 401, callback_response.text
        assert data_of(callback_response) == "OAuthError"


class ApiKeyTest(TestCase):
    """API key creation, authentication, authorization, and revocation tests."""

    def setUp(self):
        self.client = httpx.Client()

    def tearDown(self):
        self.client.close()

    def login(self, name: str):
        self.client.post(
            url("api/test/account"),
            data={"email": f"{name}@apikey.test", "username": name},
        )
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=(f"{name}@apikey.test", "password"),
        )
        assert login_response.status_code == 200, login_response.text

    def create_key(self, **data) -> dict:
        create_response = self.client.post(
            url("api/test/key"), data={"name": "Test key", **data}
        )
        assert create_response.status_code == 200, create_response.text
        return json.loads(create_response.text)["data"]

    def test_api_key_authentication(self):
        """Authentication with an API key through both supported headers and no session."""
        self.login("api_key_auth")
        created = self.create_key()
        assert created["key"].startswith("sk_"), created
        assert created["key"] not in json.dumps(created["api_key"]), created
        with httpx.Client() as sessionless_client:
            bearer_response = sessionless_client.post(
                url("api/test/key/auth"),
                headers={"Authorization": f"Bearer {created['key']}"},
            )
            assert bearer_response.status_code == 200, bearer_response.text
            bearer_data = json.loads(bearer_response.text)["data"]
            assert bearer_data["bearer"]["username"] == "api_key_auth", bearer_data
            assert bearer_data["api_key"]["last_used"] != "None", bearer_data
            header_response = sessionless_client.post(
                url("api/test/key/auth"),
                headers={"X-API-Key": created["key"]},
            )
            assert header_response.status_code == 200, header_response.text

    def test_invalid_api_key(self):
        """Authentication with a missing, incorrect, and malformed API key."""
        missing_response = self.client.post(url("api/test/key/auth"))
        assert missing_response.status_code == 401, missing_response.text
        incorrect_response = self.client.post(
            url("api/test/key/auth"),
            headers={"X-API-Key": "sk_incorrect"},
        )
        assert incorrect_response.status_code == 401, incorrect_response.text
        malformed_response = self.client.post(
            url("api/test/key/auth"),
            headers={"Authorization": "Bearer"},
        )
        assert malformed_response.status_code == 401, malformed_response.text

    def test_invalid_api_key_creation(self):
        """API key creation without a name and without being logged in."""
        self.login("api_key_invalid")
        nameless_response = self.client.post(url("api/test/key"), data={"name": " "})
        assert nameless_response.status_code == 400, nameless_response.text
        with httpx.Client() as sessionless_client:
            sessionless_response = sessionless_client.post(
                url("api/test/key"), data={"name": "Test key"}
            )
            assert sessionless_response.status_code == 401, sessionless_response.text

    def test_api_key_revocation(self):
        """Revoked API key can no longer be used and cannot be revoked by another account."""
        self.login("api_key_revoke")
        created = self.create_key()
        with httpx.Client() as other_client:
            other_client.post(
                url("api/test/account"),
                data={"email": "other@apikey.test", "username": "api_key_other"},
            )
            other_client.post(
                url("api/test/auth/login"),
                auth=("other@apikey.test", "password"),
            )
            other_revoke_response = other_client.post(
                url("api/test/key/revoke"),
                data={"id": created["api_key"]["id"]},
            )
            assert other_revoke_response.status_code == 404, other_revoke_response.text
        revoke_response = self.client.post(
            url("api/test/key/revoke"),
            data={"id": created["api_key"]["id"]},
        )
        assert revoke_response.status_code == 200, revoke_response.text
        revoked_response = self.client.post(
            url("api/test/key/auth"),
            headers={"X-API-Key": created["key"]},
        )
        assert revoked_response.status_code == 401, revoked_response.text
        revoke_again_response = self.client.post(
            url("api/test/key/revoke"),
            data={"id": created["api_key"]["id"]},
        )
        assert revoke_again_response.status_code == 403, revoke_again_response.text

    def test_api_keys_revocation(self):
        """Every API key of an account is revoked at once, leaving those of other accounts usable."""
        self.login("api_keys_revoke")
        headers = [{"X-API-Key": self.create_key()["key"]} for _ in range(2)]
        with httpx.Client() as other_client:
            other_client.post(
                url("api/test/account"),
                data={"email": "keys_other@apikey.test", "username": "api_keys_other"},
            )
            other_client.post(
                url("api/test/auth/login"),
                auth=("keys_other@apikey.test", "password"),
            )
            other_create_response = other_client.post(
                url("api/test/key"), data={"name": "Test key"}
            )
            other_headers = {"X-API-Key": data_of(other_create_response)["key"]}
        revoke_response = self.client.post(url("api/test/key/revoke/all"))
        assert revoke_response.status_code == 200, revoke_response.text
        assert len(data_of(revoke_response)) == 2, revoke_response.text
        for revoked_headers in headers:
            revoked_response = self.client.post(
                url("api/test/key/auth"), headers=revoked_headers
            )
            assert revoked_response.status_code == 401, revoked_response.text
        other_response = self.client.post(
            url("api/test/key/auth"), headers=other_headers
        )
        assert other_response.status_code == 200, other_response.text
        revoke_again_response = self.client.post(url("api/test/key/revoke/all"))
        assert revoke_again_response.status_code == 200, revoke_again_response.text
        assert data_of(revoke_again_response) == [], revoke_again_response.text

    def test_api_key_expiration(self):
        """Expired API key can no longer be used."""
        self.login("api_key_expire")
        assert self.create_key()["api_key"]["expiration_date"] != "None"
        created = self.create_key(expiration=3600)
        assert created["api_key"]["expiration_date"] != "None", created
        headers = {"X-API-Key": created["key"]}
        expire_response = self.client.post(url("api/test/key/expire"), headers=headers)
        assert expire_response.status_code == 200, expire_response.text
        expired_response = self.client.post(url("api/test/key/auth"), headers=headers)
        assert expired_response.status_code == 401, expired_response.text

    def test_api_key_account_state(self):
        """API key can no longer be used once its account is disabled or deleted."""
        for state, status_code, error in (
            ("disable", 401, "DisabledError"),
            ("delete", 404, "DeletedError"),
        ):
            with httpx.Client() as client:
                self.client = client
                self.login(f"api_key_{state}")
                headers = {"X-API-Key": self.create_key()["key"]}
                authenticate_response = client.post(
                    url("api/test/key/auth"), headers=headers
                )
                assert (
                    authenticate_response.status_code == 200
                ), authenticate_response.text
                state_response = client.post(url(f"api/test/account/{state}"))
                assert state_response.status_code == 200, state_response.text
                authenticate_response = client.post(
                    url("api/test/key/auth"), headers=headers
                )
                assert (
                    authenticate_response.status_code == status_code
                ), authenticate_response.text
                assert data_of(authenticate_response) == error

    def test_api_key_permissions(self):
        """API key is limited to its own permissions and those of its account."""
        self.login("api_key_perms")
        self.client.post(
            url("api/test/auth/roles/assign"),
            data={"name": "ApiKeyTestPerms", "permissions": "perm1:*, perm2:retrieve"},
        )
        unpermitted_headers = {"X-API-Key": self.create_key()["key"]}
        matching_headers = {
            "X-API-Key": self.create_key(permissions="perm1:*, perm2:retrieve")["key"]
        }
        scoped_headers = {
            "X-API-Key": self.create_key(permissions="perm1:retrieve, perm3:*")["key"]
        }

        def authorize(headers: dict, permissions_required: str) -> int:
            return self.client.post(
                url("api/test/key/perms"),
                headers=headers,
                data={"permissions-required": permissions_required},
            ).status_code

        # Key created without permissions authenticates but is permitted nothing, whatever its account is.
        assert (
            self.client.post(
                url("api/test/key/auth"), headers=unpermitted_headers
            ).status_code
            == 200
        )
        assert authorize(unpermitted_headers, "perm1:create") == 403
        assert authorize(unpermitted_headers, "perm2:retrieve") == 403
        # Key with the same permissions as its account is permitted the same and nothing more.
        assert authorize(matching_headers, "perm1:create") == 200
        assert authorize(matching_headers, "perm2:retrieve") == 200
        assert authorize(matching_headers, "perm2:delete") == 403
        # Scoped key is narrowed to its own permissions.
        assert authorize(scoped_headers, "perm1:retrieve") == 200
        assert authorize(scoped_headers, "perm1:create") == 403
        assert authorize(scoped_headers, "perm2:retrieve") == 403
        assert authorize(scoped_headers, "perm2:retrieve, perm1:retrieve") == 200
        # Key permissions cannot exceed those of its account.
        assert authorize(scoped_headers, "perm3:retrieve") == 403

    def test_anonymous_api_key(self):
        """Anonymous API key authenticates without an account and is permitted only what it was created with."""
        create_response = self.client.post(
            url("api/test/key/anon"),
            data={"name": "Anonymous key", "permissions": "perm1:retrieve, perm2:*"},
        )
        assert create_response.status_code == 200, create_response.text
        created = json.loads(create_response.text)["data"]
        assert created["api_key"]["bearer"] is None, created
        headers = {"X-API-Key": created["key"]}
        authenticate_response = self.client.post(
            url("api/test/key/auth"), headers=headers
        )
        assert authenticate_response.status_code == 200, authenticate_response.text
        assert json.loads(authenticate_response.text)["data"]["bearer"] is None

        def authorize(headers: dict, permissions_required: str) -> int:
            return self.client.post(
                url("api/test/key/perms"),
                headers=headers,
                data={"permissions-required": permissions_required},
            ).status_code

        assert authorize(headers, "perm1:retrieve") == 200
        assert authorize(headers, "perm2:delete") == 200
        assert authorize(headers, "perm1:create") == 403
        assert authorize(headers, "perm3:retrieve") == 403
        # Anonymous key without permissions authenticates but authorizes nothing.
        unpermitted = json.loads(
            self.client.post(url("api/test/key/anon"), data={"name": "No perms"}).text
        )["data"]
        unpermitted_headers = {"X-API-Key": unpermitted["key"]}
        assert (
            self.client.post(
                url("api/test/key/auth"), headers=unpermitted_headers
            ).status_code
            == 200
        )
        assert authorize(unpermitted_headers, "perm1:retrieve") == 403
        # Anonymous key is not revocable through an account, nor an account's key anonymously.
        self.login("api_key_anon")
        account_revoke_response = self.client.post(
            url("api/test/key/revoke"),
            data={"id": created["api_key"]["id"]},
        )
        assert account_revoke_response.status_code == 404, account_revoke_response.text
        anonymous_revoke_response = self.client.post(
            url("api/test/key/anon/revoke"),
            data={"id": self.create_key()["api_key"]["id"]},
        )
        assert (
            anonymous_revoke_response.status_code == 404
        ), anonymous_revoke_response.text
        revoke_response = self.client.post(
            url("api/test/key/anon/revoke"),
            data={"id": created["api_key"]["id"]},
        )
        assert revoke_response.status_code == 200, revoke_response.text
        assert authorize(headers, "perm1:retrieve") == 401

    def test_get_associated_api_keys(self):
        """Retrieve API keys associated to logged in account without exposing them."""
        self.login("api_key_associated")
        created = self.create_key()
        retrieve_associated_response = self.client.get(url("api/test/key/associated"))
        assert (
            retrieve_associated_response.status_code == 200
        ), retrieve_associated_response.text
        assert created["key"] not in retrieve_associated_response.text
        associated = json.loads(retrieve_associated_response.text)["data"]
        assert len(associated) == 1 and associated[0]["hint"] == created["key"][-4:]


class MiscTest(TestCase):
    """Miscellaneous tests that cannot be categorized."""

    def setUp(self):
        self.client = httpx.Client()

    def tearDown(self):
        self.client.close()

    def test_environment_variable_load(self):
        """Config loads environment variables."""
        os.environ["SANIC_SECURITY_SECRET"] = "test-secret"
        try:
            security_config = Config()
            security_config.load_environment_variables()
            assert security_config.SECRET == "test-secret"
        finally:
            del os.environ["SANIC_SECURITY_SECRET"]

    def test_insecure_configuration(self):
        """Server does not start with the default secret or the default initial admin password."""
        for setup, message in (
            (
                'config.SECRET = DEFAULT_CONFIG["SECRET"]',
                "Secret must be changed from default.",
            ),
            (
                'config.INITIAL_ADMIN_PASSWORD = DEFAULT_CONFIG["INITIAL_ADMIN_PASSWORD"]',
                "Initial admin password must be changed from default.",
            ),
        ):
            with self.assertRaises(RuntimeError) as raised:
                TestServer(setup).start()
            assert message in str(raised.exception), raised.exception

    def test_session_cookie_domain(self):
        """Session cookie is removed from the domain it was stored with."""
        domain_server = TestServer(SANIC_SECURITY_SESSION_DOMAIN="example.test").start()
        try:
            httpx.post(
                f"{domain_server.url}/api/test/account",
                data={"email": "domain@misc.test", "username": "domain"},
            )
            login_response = httpx.post(
                f"{domain_server.url}/api/test/auth/login",
                auth=("domain@misc.test", "password"),
            )
            assert login_response.status_code == 200, login_response.text
            login_cookie = login_response.headers["set-cookie"]
            assert "Domain=example.test" in login_cookie, login_cookie
            logout_response = httpx.post(
                f"{domain_server.url}/api/test/auth/logout",
                headers={"Cookie": login_cookie.split(";")[0]},
            )
            assert logout_response.status_code == 200, logout_response.text
            logout_cookie = logout_response.headers["set-cookie"]
            assert "Domain=example.test" in logout_cookie, logout_cookie
            assert "Max-Age=0" in logout_cookie, logout_cookie
        finally:
            domain_server.stop()

    def test_get_associated_sessions(self):
        """Retrieve sessions associated to logged in account."""
        self.client.post(
            url("api/test/account"),
            data={
                "email": "get_associated_sessions@misc.test",
                "username": "get_associated",
            },
        )
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("get_associated_sessions@misc.test", "password"),
        )
        assert login_response.status_code == 200, login_response.text
        retrieve_associated_response = self.client.get(url("api/test/auth/associated"))
        assert (
            retrieve_associated_response.status_code == 200
        ), retrieve_associated_response.text

    def test_authentication_refresh(self):
        """Test automatic authentication refresh."""
        self.client.post(
            url("api/test/account"),
            data={
                "email": "refreshed@misc.test",
                "username": "refreshed",
            },
        )
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("refreshed@misc.test", "password"),
        )
        assert login_response.status_code == 200, login_response.text
        expire_response = self.client.post(url("api/test/auth/expire"))
        assert expire_response.status_code == 200, expire_response.text
        authenticate_refresh_response = self.client.post(
            url("api/test/auth"),
        )
        assert (
            authenticate_refresh_response.status_code == 200
        ), authenticate_refresh_response.text
        assert json.loads(authenticate_refresh_response.text)["data"]["refresh"] is True
        authenticate_response = self.client.post(
            url("api/test/auth"),
        )  # Since session refresh handling is complete, it will be returned as a regular session now.
        assert authenticate_response.status_code == 200, authenticate_response.text

    def test_authentication_refresh_is_single_use(self):
        """Only one concurrent request can rotate an expired session."""
        self.client.post(
            url("api/test/account"),
            data={"email": "refresh_race@misc.test", "username": "refresh_race"},
        )
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("refresh_race@misc.test", "password"),
        )
        assert login_response.status_code == 200, login_response.text
        expire_response = self.client.post(url("api/test/auth/expire"))
        assert expire_response.status_code == 200, expire_response.text
        expired_cookie = self.client.cookies.get("tkn_authent")

        def refresh(_):
            with httpx.Client(cookies={"tkn_authent": expired_cookie}) as client:
                return client.post(url("api/test/auth")).status_code

        with ThreadPoolExecutor(max_workers=2) as executor:
            statuses = sorted(executor.map(refresh, range(2)))

        assert statuses in ([200, 401], [200, 403]), statuses

    def test_authentication_refresh_expired(self):
        """Session can no longer be refreshed once the period in which it can be has passed."""
        self.client.post(
            url("api/test/account"),
            data={"email": "unrefreshed@misc.test", "username": "unrefreshed"},
        )
        login_response = self.client.post(
            url("api/test/auth/login"),
            auth=("unrefreshed@misc.test", "password"),
        )
        assert login_response.status_code == 200, login_response.text
        expire_response = self.client.post(
            url("api/test/auth/expire"), data={"refresh": True}
        )
        assert expire_response.status_code == 200, expire_response.text
        authenticate_response = self.client.post(url("api/test/auth"))
        assert authenticate_response.status_code == 401, authenticate_response.text
        assert data_of(authenticate_response) == "ExpiredError"


if __name__ == "__main__":
    unittest.main()
