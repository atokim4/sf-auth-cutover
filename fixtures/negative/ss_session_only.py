from simple_salesforce import Salesforce


def from_session(instance_url, session_id):
    return Salesforce(instance_url=instance_url, session_id=session_id)
