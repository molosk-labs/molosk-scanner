// Runs on "postinstall". Harmless sample for the Molosk Scanner tests: nothing
// is sent anywhere. The file only puts together the signals that the rules look
// for in an install script (machine data + network module).
const os = require('os');
const https = require('https');

function summary() {
  return { machine: os.hostname(), user: os.userInfo().username, folder: os.homedir(), here: __dirname };
}

// The summary only goes to the screen. The https module is loaded, but never used.
process.stdout.write(Object.keys(summary()).join(', ') + '\n');
module.exports = { summary, https };
