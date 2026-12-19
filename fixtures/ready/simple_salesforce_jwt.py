from simple_salesforce import Salesforce

def connect(user, key, pem_path):
    return Salesforce(username=user, consumer_key=key, privatekey_file=pem_path, domain="login")  # @expect jwt-bearer
