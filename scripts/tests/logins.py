"""gcloud-style login tokens for tests, signed by a key made here instead of Google's."""
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from arena.submitter import GCLOUD_CLIENT, GOOGLE_ISSUER

SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def login_token(email="tester@example.edu", key=SIGNING_KEY, algorithm="RS256", **claims):
    now = int(time.time())
    payload = {"iss": GOOGLE_ISSUER, "aud": GCLOUD_CLIENT, "iat": now, "exp": now + 3600,
               "email": email, "email_verified": True, **claims}
    return jwt.encode({k: v for k, v in payload.items() if v is not None}, key, algorithm=algorithm)
