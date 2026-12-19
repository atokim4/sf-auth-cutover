from simple_salesforce import Salesforce as SF


def client(cfg):
    return SF(  # @expect oauth-password
        username=cfg.user,
        password=cfg.password,
        consumer_key=cfg.key,
        consumer_secret=cfg.secret,
    )
