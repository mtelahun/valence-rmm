import { chromium } from 'playwright-core'; import fs from 'fs'; import http from 'http'; import { spawnSync } from 'child_process';
const M='node_modules/@devolutions/', files={'/':['web/index.html','text/html'],'/iron-remote-desktop.js':[M+'iron-remote-desktop/iron-remote-desktop.js','text/javascript'],'/iron-remote-desktop-rdp.js':[M+'iron-remote-desktop-rdp/iron-remote-desktop-rdp.js','text/javascript']};
const sleep=ms=>new Promise(r=>setTimeout(r,ms)), win=process.platform==='win32';
const ps=c=>{if(!win)return'';const r=spawnSync('powershell',['-NoProfile','-Command',c],{encoding:'utf8',timeout:60000});return (r.stdout+r.stderr).trim().replace(/^/gm,'| ')};
const b=await chromium.launch(win?{channel:'chrome'}:{executablePath:'/usr/bin/google-chrome',args:['--no-sandbox']});
const p=await b.newPage({viewport:{width:1300,height:760}});
const logs=[];p.on('console',m=>logs.push(m.text().slice(0,300)));p.on('pageerror',e=>logs.push('PAGE ERROR '+e));
http.createServer((q,r)=>{const f=files[q.url];if(!f){r.writeHead(404).end();return}r.writeHead(200,{'content-type':f[1]}).end(fs.readFileSync(f[0]))}).listen(9700,'127.0.0.1');
await p.goto('http://127.0.0.1:9700/');await p.waitForFunction(()=>window.isReady,null,{timeout:30000});console.log('page ready');
if(!win){console.log(await p.evaluate(()=>window.start('a','b')));await sleep(500);console.log(logs.slice(-4));await b.close();process.exit(0)}
const {PD_USER:user,PD_PASS:pass}=process.env;
const shot=n=>p.screenshot({path:`out/${n}.png`}), ended=()=>p.evaluate(()=>window.endedText??'still open');
const screen=n=>ps(`Add-Type -A System.Windows.Forms,System.Drawing;$b=[Windows.Forms.SystemInformation]::VirtualScreen;$i=New-Object Drawing.Bitmap $b.Width,$b.Height;[Drawing.Graphics]::FromImage($i).CopyFromScreen($b.Location,[Drawing.Point]::Empty,$b.Size);$i.Save("$PWD\\out\\${n}.png");"$($b.Width)x$($b.Height) session $([Diagnostics.Process]::GetCurrentProcess().SessionId)"`);
const type=async t=>{await p.keyboard.type(t,{delay:40});await sleep(400);await p.keyboard.press('Enter')};
const wait=async(f,s)=>{for(let i=0;i<s;i++){if(fs.existsSync(f))return fs.readFileSync(f,'latin1').replace(/\0/g,'').trim();await sleep(1000)}return'MISSING'};
const start=(u,w)=>Promise.race([p.evaluate(([u,w])=>window.start(u,w),[u,w]),sleep(60000).then(()=>'no answer in 60 s')]);
console.log('own screen before:',screen('own-before'));console.log(ps('quser; qwinsta'));
console.log('wrong password:',await start(user,'not the password'));
await p.reload();await p.waitForFunction(()=>window.isReady);
const ok=await start(user,pass);console.log('right password:',ok);
if(!ok.startsWith('connected')){console.log(logs.slice(-8));process.exit(1)}
for(let i=0;i<8;i++){await sleep(5000);if(!ps('quser').includes(user))continue;break}
await sleep(20000);await shot('desktop');console.log(ps('quser; qwinsta'));console.log('state:',await ended(),'; password blanked',await p.evaluate(()=>window.blanked),'times');
if(process.env.QUICK){for(const n of [0,1]){const d=fs.readFileSync(`out/${n}-from-browser.bin`),q=Buffer.from('NTLMSSP\0');
 for(let i=d.indexOf(q);i>=0;i=d.indexOf(q,i+1)){const type=d.readUInt32LE(i+8);console.log(`connection ${n}: NTLM message type ${type}`+(type===3?`, NTLMv2 response ${d.readUInt16LE(i+20)} bytes at ${d.readUInt32LE(i+24)}, readable: ${i+d.readUInt32LE(i+24)+d.readUInt16LE(i+20)<=d.length}`:''))}}
 for(const n of [0,1]){const d=fs.readFileSync(`out/${n}-to-browser.bin`);const i=d.indexOf(Buffer.from('NTLMSSP\0'));console.log(`connection ${n}: server challenge readable:`,i>=0&&d.readUInt32LE(i+8)===2)}
 await b.close();process.exit(0)}
console.log('own screen during:',screen('own-during'));
await p.locator('iron-remote-desktop').click({position:{x:640,y:350}});
await sleep(12000);await shot('start');await p.locator('iron-remote-desktop').click({position:{x:640,y:350}});await sleep(1500);await type('who');console.log('typed command ran as:',await wait('C:\\pd\\who.txt',20));await shot('after-type');
await type('up');await sleep(9000);await shot('uac');console.log('elevated before accepting:',fs.existsSync('C:\\pd\\admin.txt'),'; consent running:',ps('@(Get-Process consent -EA 0).Count'));
await p.keyboard.press('Alt+y');const g=await wait('C:\\pd\\admin.txt',15);console.log('UAC accepted:',/S-1-16-12288/.test(g)?'ran elevated':g.slice(0,200));await shot('after-uac');
const mem=()=>ps(`$c=(Get-Process chrome|Measure WorkingSet64 -Sum).Sum/1MB;$r=(Get-Process pd-relay).WorkingSet64/1MB;"chrome {0:n0} MB, relay {1:n1} MB" -f $c,$r`);
await p.keyboard.press('Escape');await sleep(500);await type('scroll');await sleep(4000);
const cdp=await p.context().newCDPSession(p);for(let i=0;i<3;i++){await sleep(5000);console.log('memory, normal speed:',mem())}await shot('scrolling');await cdp.send('Emulation.setCPUThrottlingRate',{rate:20});
for(let i=0;i<6;i++){await sleep(10000);console.log(`memory, 20x slower, ${(i+1)*10} s:`,mem())}
await cdp.send('Emulation.setCPUThrottlingRate',{rate:1});await sleep(5000);await shot('after-slow');await sleep(0);console.log('state:',await ended());
await p.evaluate(()=>window.stop());await sleep(4000);console.log('after stop:',await ended());console.log(ps('quser'));
fs.writeFileSync('out/console.log',logs.join('\n'));await b.close();
// What the Server could read: the password in the encodings Windows and browsers use.
for(const f of fs.readdirSync('out').filter(f=>f.endsWith('.bin'))){const d=fs.readFileSync('out/'+f);
 const has=t=>[['utf8',Buffer.from(t)],['utf16',Buffer.from(t,'utf16le')],['base64',Buffer.from(Buffer.from(t).toString('base64').replace(/=+$/,''))]].filter(([,x])=>d.includes(x)).map(([n])=>n);
 console.log(f,d.length,'bytes; password found as:',has(pass).join()||'nothing','; user name found as:',has(user).join()||'nothing')}
process.exit(0);
