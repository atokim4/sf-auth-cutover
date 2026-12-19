from simple_salesforce import SalesforceLogin

# "migrated" to the connected app, but username is still passed: still grant_type=password
session_id, instance = SalesforceLogin(username="int@example.com", consumer_key="k", consumer_secret="s", domain="acme.my")  # @expect oauth-password
