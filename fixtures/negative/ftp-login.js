const ftp = require('basic-ftp');
async function upload(user, pass) {
  const client = new ftp.Client();
  await client.access({ host: 'ftp.example.org' });
  await client.login(user, pass);
}
module.exports = { upload };
