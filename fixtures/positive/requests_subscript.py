# token request body built key by key
import requests

TOKEN_URL = "https://login.salesforce.com/services/oauth2/token"


def login(username, password, token):
    data = {"client_id": "id", "client_secret": "secret"}
    data["grant_type"] = "password"  # @expect oauth-password
    data["username"] = username
    data["password"] = password + token
    return requests.post(TOKEN_URL, data=data, timeout=30).json()
