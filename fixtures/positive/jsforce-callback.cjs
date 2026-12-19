var Connection = require('jsforce').Connection;
var conn = new Connection();
conn.login(process.env.USERNAME, process.env.PASSWORD, function (err, userInfo) { // @expect soap-login
  if (err) return console.error(err);
  console.log(userInfo.id);
});
