import os
import requests

LOGIN = os.getenv("SF_LOGIN_URL", "https://login.salesforce.com")


def token():
    r = requests.post(
        f"{LOGIN}/services/oauth2/token",
        data={
            "grant_type": "password",  # @expect oauth-password
            "client_id": os.environ["SF_CLIENT_ID"],
            "client_secret": os.environ["SF_CLIENT_SECRET"],
            "username": os.environ["SF_USERNAME"],
            "password": os.environ["SF_PASSWORD"],
        },
        timeout=30,
    )
    r.raise_for_status()
    return r.json()
