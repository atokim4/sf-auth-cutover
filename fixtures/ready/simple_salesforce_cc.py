import os
from simple_salesforce import Salesforce

sf = Salesforce(  # @expect client-credentials
    consumer_key=os.environ["SF_CONSUMER_KEY"],
    consumer_secret=os.environ["SF_CONSUMER_SECRET"],
    domain="acme.my",
)
