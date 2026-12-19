import os
from simple_salesforce import Salesforce

sf = Salesforce(username=os.environ["SF_USER"], password=os.environ["SF_PASSWORD"], security_token=os.environ["SF_TOKEN"])  # @expect soap-login
