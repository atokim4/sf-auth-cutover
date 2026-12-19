import simple_salesforce as ss


def connect(user, pw, token):
    return ss.Salesforce(user, pw, token)  # @expect soap-login
