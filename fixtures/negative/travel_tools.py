# Look-alike: one tools module talks to many APIs. The Amadeus client credentials call is not Salesforce;
# the Salesforce tool lower down only reads records with a token it is given.
import httpx

AMADEUS_HOST = "https://test.api.amadeus.com"


def amadeus_token(client: httpx.Client) -> str:
    resp = client.post(
        f"{AMADEUS_HOST}/v1/security/oauth2/token",
        data={"grant_type": "client_credentials", "client_id": "local", "client_secret": "local-secret"},
    )
    return resp.json()["access_token"]


















































def salesforce_accounts(client: httpx.Client, instance_url: str, access_token: str) -> list:
    resp = client.get(f"{instance_url}/services/data/v62.0/query", params={"q": "SELECT Id FROM Account"},
                      headers={"Authorization": f"Bearer {access_token}"})
    return resp.json()["records"]
