from os import environ
from types import SimpleNamespace

from sanic.utils import str_to_bool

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

DEFAULT_CONFIG = {
    "SECRET": "This is a big secret. Shhhhh",
    "PUBLIC_SECRET": None,
    "OAUTH_CLIENT": None,
    "OAUTH_SECRET": None,
    "OAUTH_REDIRECT": None,
    "SESSION_SAMESITE": "Strict",
    "SESSION_SECURE": True,
    "SESSION_HTTPONLY": True,
    "SESSION_DOMAIN": None,
    "SESSION_PREFIX": "tkn",
    "SESSION_ENCODING_ALGORITHM": "HS256",
    "MAX_CHALLENGE_ATTEMPTS": 3,
    "CAPTCHA_SESSION_EXPIRATION": 180,
    "CAPTCHA_FONT": "captcha-font.ttf",
    "CAPTCHA_VOICE": "captcha-voice/",
    "TWO_STEP_SESSION_EXPIRATION": 300,
    "AUTHENTICATION_SESSION_EXPIRATION": 86400,
    "AUTHENTICATION_REFRESH_EXPIRATION": 604800,
    "ALLOW_LOGIN_WITH_USERNAME": False,
    "INITIAL_ADMIN_EMAIL": "admin@example.com",
    "INITIAL_ADMIN_PASSWORD": "admin123",
    "IP_RECOGNITION": True,
    "API_KEY_PREFIX": "sk",
    "API_KEY_HEADER": "X-API-Key",
    "API_KEY_EXPIRATION": 7776000,
    "PASSWORD_MIN_LENGTH": 8,
    "MAX_LOGIN_ATTEMPTS": 5,
    "LOGIN_LOCKOUT_EXPIRATION": 300,
    "SMTP_HOSTNAME": "smtp.example.com",
    "SMTP_PORT": 587,
    "SMTP_USERNAME": None,
    "SMTP_PASSWORD": None,
    "SMTP_FROM": "noreply@example.com",
    "SMTP_START_TLS": True,
    "TEMPLATE_PATH": "email-template.html",
    "TEST_DATABASE_URL": "sqlite://db.sqlite3",
}


class Config(SimpleNamespace):
    """
    Sanic Security configuration.

    Attributes:
        SECRET (str): The secret used by the hashing algorithm for generating and signing JWTs. This should be a string unique to your application. Keep it safe.
        PUBLIC_SECRET (str): The secret used for verifying and decoding JWTs and can be publicly shared. This should be a string unique to your application.
        OAUTH_CLIENT (str): The client ID provided by the OAuth provider, this is used to identify the application making the OAuth request.
        OAUTH_SECRET (str): The client secret provided by the OAuth provider, this is used in conjunction with the client ID to authenticate the application.
        OAUTH_REDIRECT (str): The redirect URI registered with the OAuth provider, This is the URI where the user will be redirected after a successful authentication.
        SESSION_SAMESITE (str): The SameSite attribute of session cookies.
        SESSION_SECURE (bool): The Secure attribute of session cookies.
        SESSION_HTTPONLY (bool): The HttpOnly attribute of session cookies. HIGHLY recommended that you do not turn this off, unless you know what you are doing.
        SESSION_DOMAIN (bool): The Domain attribute of session cookies.
        SESSION_ENCODING_ALGORITHM (str): The algorithm used to encode sessions to a JWT.
        SESSION_PREFIX (str): Prefix attached to the beginning of session cookies.
        MAX_CHALLENGE_ATTEMPTS (str): The maximum amount of session challenge attempts allowed.
        CAPTCHA_SESSION_EXPIRATION (int): The amount of seconds till captcha session expiration on creation. Setting to 0 will disable expiration.
        CAPTCHA_FONT (str): The file path to the font being used for captcha generation.
        CAPTCHA_VOICE (str): The directory of the voice library being used for audio captcha generation.
        TWO_STEP_SESSION_EXPIRATION (int):  The amount of seconds till two-step session expiration on creation. Setting to 0 will disable expiration.
        AUTHENTICATION_SESSION_EXPIRATION (int): The amount of seconds till authentication session expiration on creation. Setting to 0 will disable expiration.
        AUTHENTICATION_REFRESH_EXPIRATION (int): The amount of seconds till authentication session refresh expiration. Setting to 0 will disable refresh mechanism.
        ALLOW_LOGIN_WITH_USERNAME (bool): Allows login via username and email.
        IP_RECOGNITION (bool): Client will be logged out if ip address is unrecognized.
        API_KEY_PREFIX (str): Prefix attached to the beginning of API keys, making them identifiable to users and secret scanners.
        API_KEY_HEADER (str): The header API keys are retrieved from when not provided as a bearer token via the authorization header.
        API_KEY_EXPIRATION (int): The amount of seconds till API key expiration on creation. Setting to 0 will disable expiration.
        PASSWORD_MIN_LENGTH (int): The minimum amount of characters a password must contain.
        MAX_LOGIN_ATTEMPTS (int): The amount of consecutive failed logins allowed before an account is temporarily locked. Setting to 0 will disable locking.
        LOGIN_LOCKOUT_EXPIRATION (int): The amount of seconds an account is locked for once the maximum amount of failed logins is reached.
        INITIAL_ADMIN_EMAIL (str): Email used when creating the initial admin account.
        INITIAL_ADMIN_PASSWORD (str): Password used when creating the initial admin account.
        SMTP_HOSTNAME (str): The hostname of the SMTP server used for sending emails.
        SMTP_PORT (int): The port of the SMTP server used for sending emails.
        SMTP_USERNAME (str): The username used to authenticate with the SMTP server.
        SMTP_PASSWORD (str): The password used to authenticate with the SMTP server. Keep it safe.
        SMTP_FROM (str): The address emails are sent from, and that recipients will see as the sender.
        SMTP_START_TLS (bool): Upgrades the SMTP connection to TLS via STARTTLS before authenticating.
        TEMPLATE_PATH (str): The file path to the HTML template used when rendering emails. Raw text is sent if the file does not exist.
        TEST_DATABASE_URL (str): Database URL for connecting to the database Sanic Security will use for testing
    """

    SECRET: str
    PUBLIC_SECRET: str
    OAUTH_CLIENT: str
    OAUTH_SECRET: str
    OAUTH_REDIRECT: str
    SESSION_SAMESITE: str
    SESSION_SECURE: bool
    SESSION_HTTPONLY: bool
    SESSION_DOMAIN: str
    SESSION_ENCODING_ALGORITHM: str
    SESSION_PREFIX: str
    MAX_CHALLENGE_ATTEMPTS: int
    CAPTCHA_SESSION_EXPIRATION: int
    CAPTCHA_FONT: str
    CAPTCHA_VOICE: str
    TWO_STEP_SESSION_EXPIRATION: int
    AUTHENTICATION_SESSION_EXPIRATION: int
    AUTHENTICATION_REFRESH_EXPIRATION: int
    ALLOW_LOGIN_WITH_USERNAME: bool
    IP_RECOGNITION: bool
    API_KEY_PREFIX: str
    API_KEY_HEADER: str
    API_KEY_EXPIRATION: int
    PASSWORD_MIN_LENGTH: int
    MAX_LOGIN_ATTEMPTS: int
    LOGIN_LOCKOUT_EXPIRATION: int
    INITIAL_ADMIN_EMAIL: str
    INITIAL_ADMIN_PASSWORD: str
    SMTP_HOSTNAME: str
    SMTP_PORT: int
    SMTP_USERNAME: str
    SMTP_PASSWORD: str
    SMTP_FROM: str
    SMTP_START_TLS: bool
    TEMPLATE_PATH: str
    TEST_DATABASE_URL: str

    def __init__(self, default_config: dict = None):
        super().__init__(**(default_config or DEFAULT_CONFIG))
        self.load_environment_variables()

    def load_environment_variables(self, env_prefix: str = "SANIC_SECURITY_"):
        for key, value in environ.items():
            if not key.startswith(env_prefix):
                continue

            _, config_key = key.split(env_prefix, 1)

            for converter in (int, float, str_to_bool, str):
                try:
                    setattr(self, config_key, converter(value))
                    break
                except ValueError:
                    pass


config = Config(DEFAULT_CONFIG)
