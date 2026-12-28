import { readFile, writeFile } from 'node:fs/promises';
import { webcrypto } from 'node:crypto';

// All configuration below is already public on the panel.
const html = await readFile('index.html', 'utf8');
const {status: topic, verifyPublicHex} = JSON.parse(html.match(/const PUBLIC = Object\.freeze\((\{[^\n]+?\})\);/)[1]);
const key = await webcrypto.subtle.importKey('raw', Buffer.from(verifyPublicHex, 'hex'),
  {name:'ECDSA', namedCurve:'P-256'}, false, ['verify']);
const hosts = ['ntfy.adminforge.de','ntfy.hostux.net'];
const now = Math.floor(Date.now()/1000);
async function readHost(host) {
  const response = await fetch('https://' + host + '/' + encodeURIComponent(topic) + '/json?poll=1&since=12h',
    {signal:AbortSignal.timeout(16000), redirect:'error'});
  if (!response.ok) throw Error('HTTP ' + response.status);
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > 4*1024*1024) throw Error('oversize response');
    chunks.push(chunk);
  }
  const records = [];
  for (const line of Buffer.concat(chunks).toString('utf8').trim().split('\n')) {
    if (!line || line.length > 8192) continue;
    const {event, topic: actual, message, time} = JSON.parse(line);
    if (event !== 'message' || actual !== topic || typeof message !== 'string' || message.length > 1024 ||
        !Number.isSafeInteger(time) || time < now-12*3600 || time > now+30) continue;
    const parts = message.split('|');
    const signature = parts.pop();
    if (!/^[a-f0-9]{128}$/.test(signature)) continue;
    if (parts[0] === 'KR3' && parts[1] === 'S') {
      if (!/^[0-9]{10}$/.test(parts[2]) || +parts[2] < now-12*3600 || +parts[2] > now+5) continue;
      if (parts.length >= 14 && parts[13] !== host) continue;
    } else if (parts[0] === 'KR4' && parts[1] === 'B' && parts.length === 5) {
      if (now-time > 35*60) continue;
    } else continue;
    if (await webcrypto.subtle.verify({name:'ECDSA',hash:'SHA-256'}, key,
        Buffer.from(signature,'hex'), new TextEncoder().encode(parts.join('|'))))
      records.push({sourceHost:host,time,message});
  }
  return records;
}
const results = await Promise.allSettled(hosts.map(readHost));
for (const [i,r] of results.entries())
  console.log(hosts[i], r.status === 'fulfilled' ? r.value.length + ' signed records' : 'read failed');
const records = results.filter(r => r.status === 'fulfilled').flatMap(r => r.value);
if (!records.length) throw Error('No signed records available; keep previous deployment');
records.sort((a,b) => a.time-b.time || a.sourceHost.localeCompare(b.sourceHost));
await writeFile(process.argv[2], JSON.stringify({version:1,checkedAt:now,records:records.slice(-1200)}));
