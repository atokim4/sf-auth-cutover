from simple_salesforce import Salesforce

sf = Salesforce(consumer_key="k", consumer_secret="s", domain="login")  # @expect client-credentials
