class Salesforce:
    """Our own fake used in unit tests; not simple-salesforce."""

    def __init__(self, username=None, password=None, security_token=None):
        self.username = username


fake = Salesforce(username="x", password="y", security_token="z")
