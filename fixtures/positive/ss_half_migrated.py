from simple_salesforce import Salesforce

# consumer key/secret added, old arguments left in: security_token wins, still SOAP login()
sf = Salesforce(username="u", password="p", security_token="t", consumer_key="k", consumer_secret="s", domain="acme.my")  # @expect soap-login
