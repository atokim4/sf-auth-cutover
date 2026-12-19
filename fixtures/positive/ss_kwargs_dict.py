import os
from simple_salesforce import Salesforce

cfg = {"username": os.getenv("SF_USER"), "password": os.getenv("SF_PASS"), "security_token": os.getenv("SF_TOKEN")}
sf = Salesforce(**cfg)  # @expect soap-login
