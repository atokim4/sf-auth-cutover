import requests


def token(user, pw):
    return requests.post(
        "https://sso.example.org/realms/main/protocol/openid-connect/token",
        data={"grant_type": "password", "username": user, "password": pw, "client_id": "cli"},
    ).json()
