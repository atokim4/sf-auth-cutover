const jsforce = require('jsforce');

class SalesforceClient {
  constructor() {
    this.conn = new jsforce.Connection({ loginUrl: process.env.SF_LOGIN_URL, version: '58.0' });
  }

  async init(user, pass) {
    await this.conn.login(user, pass); // @expect soap-login
  }
}

module.exports = SalesforceClient;
