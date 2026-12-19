from django.conf import settings
from simple_salesforce import Salesforce


def get_client():
    return Salesforce(**settings.SALESFORCE)  # @expect username-password
