"""Who submits an experiment: clients send the person's gcloud login token, and the manager checks it.

Google signs the token, so the manager learns whose login it is without trusting the caller.
The token works as that person's login for up to an hour: never log it, store it or return it.
"""
from __future__ import annotations

import re
import subprocess
from functools import lru_cache
from urllib.parse import urlsplit

GOOGLE_ISSUER = "https://accounts.google.com"
GOOGLE_KEYS = "https://www.googleapis.com/oauth2/v3/certs"
GCLOUD_CLIENT = "32555940559.apps.googleusercontent.com"   # gcloud's own public client ID, the same for everyone
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
_HOW = ("Submit with the Arena MCP server or the dashboard, on a machine where you have run `gcloud auth login` "
        "with your own account.")


class LoginCheckUnavailable(RuntimeError):
    """Google's signing keys could not be read, so no login can be checked."""


def login_header(base_url: str) -> dict[str, str]:
    """This machine's gcloud login, for a submission to base_url. Raises ValueError with the fix."""
    url = urlsplit(base_url)
    if url.scheme != "https" and url.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError(f"Submitting sends your gcloud login, which must not cross the network unencrypted to "
                         f"{url.hostname}. Open a tunnel with `ssh -L 8000:127.0.0.1:8000 {url.hostname}` "
                         "and use http://127.0.0.1:8000, or serve the manager over HTTPS.")
    try:
        result = subprocess.run(["gcloud", "auth", "print-identity-token"], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=30)
    except FileNotFoundError as error:
        raise ValueError("gcloud is not installed here, and submitting needs your gcloud login. "
                         "Install the Google Cloud CLI, then run `gcloud auth login`.") from error
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError(f"gcloud did not return your login. Run `gcloud auth login`, then retry. ({error})") from error
    token = result.stdout.strip()
    if result.returncode or not token:
        raise ValueError("gcloud has no usable login here. Run `gcloud auth login`, then retry. "
                         f"gcloud said: {result.stderr.strip()[:300] or 'nothing'}")
    return {"Authorization": f"Bearer {token}"}


@lru_cache(maxsize=1)
def _google_keys():
    import jwt
    return jwt.PyJWKClient(GOOGLE_KEYS, timeout=10)


def _signing_key(token: str):
    return _google_keys().get_signing_key_from_jwt(token).key


def verified_submitter(authorization: str | None) -> str:
    """The username behind an Authorization header. Raises ValueError with the fix if it proves nobody."""
    import jwt
    scheme, _, token = (authorization or "").strip().partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise ValueError(f"Every experiment must come from a person's gcloud login, and this had none. {_HOW}")
    token = token.strip()
    try:
        claims = jwt.decode(token, _signing_key(token), algorithms=["RS256"], audience=GCLOUD_CLIENT,
                            issuer=GOOGLE_ISSUER, leeway=60, options={"require": ["exp", "iat", "iss", "aud"]})
    except jwt.PyJWKClientConnectionError as error:
        raise LoginCheckUnavailable("The manager could not reach Google to check your login, so nothing was queued. "
                                    f"Check that it can open {GOOGLE_KEYS}, then retry.") from error
    except jwt.ExpiredSignatureError as error:
        raise ValueError(f"This gcloud login token has expired; submit again to use a new one. {_HOW}") from error
    except jwt.PyJWTError as error:
        raise ValueError(f"This is not a valid gcloud login token. {_HOW}") from error
    email = claims.get("email")
    if not isinstance(email, str) or claims.get("email_verified") is not True:
        raise ValueError(f"This gcloud login has no verified email address. {_HOW}")
    if email.endswith(".gserviceaccount.com"):
        raise ValueError(f"This gcloud login is a service account, which does not say who is submitting. {_HOW}")
    name = email.split("@", 1)[0]   # the address itself is not kept
    if not _NAME.fullmatch(name):
        raise ValueError("The part of your email address before the @ cannot be used as a name. Use an account whose "
                         "name has up to 64 letters, digits, dots, underscores, plus signs or hyphens.")
    return name
