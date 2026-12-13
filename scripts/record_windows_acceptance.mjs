#!/usr/bin/env node
// Capture only the dedicated acceptance tab. No input API is used.
import {spawn} from 'node:child_process';
import {writeFile} from 'node:fs/promises';
const output=process.argv[2],seconds=Number(process.argv[3]??60);
const screencast=process.argv.includes('--screencast');
if(!output||seconds<5||seconds>180)throw Error('Output and bounded duration required');
const pages=await(await fetch('http://127.0.0.1:18712/json/list')).json();
const page=pages.find(p=>p.type==='page'&&p.url.startsWith('http://192.168.10.40:18711/'));
if(!page)throw Error('Acceptance page missing');
const socket=new WebSocket(page.webSocketDebuggerUrl);let id=0;const pending=new Map();
await new Promise((resolve,reject)=>{socket.addEventListener('open',resolve,{once:true});socket.addEventListener('error',reject,{once:true});});
let latest=null;
socket.addEventListener('message',e=>{const r=JSON.parse(e.data);if(r.method==='Page.screencastFrame'){latest=Buffer.from(r.params.data,'base64');void call('Page.screencastFrameAck',{sessionId:r.params.sessionId});return;}const p=pending.get(r.id);if(!p)return;pending.delete(r.id);clearTimeout(p.timer);r.error?p.reject(Error(JSON.stringify(r.error))):p.resolve(r.result);});
function call(method,params={}){return new Promise((resolve,reject)=>{const n=++id,timer=setTimeout(()=>{pending.delete(n);reject(Error('CDP timeout'));},10000);pending.set(n,{resolve,reject,timer});socket.send(JSON.stringify({id:n,method,params}));});}
const fps=10;let frames=0;
if(screencast){
 await call('Page.startScreencast',{format:'jpeg',quality:85,maxWidth:1920,maxHeight:1440,everyNthFrame:1});
 const deadline=performance.now()+10000;
 while(!latest){if(performance.now()>deadline)throw Error('No screencast frame');await new Promise(r=>setTimeout(r,20));}
}
const start=performance.now();
const ffmpeg=spawn('ffmpeg',['-hide_banner','-loglevel','error','-y','-f','image2pipe','-framerate',String(fps),'-vcodec','mjpeg','-i','pipe:0','-an','-c:v','libx264','-preset','veryfast','-crf','19','-threads','2','-vf','pad=ceil(iw/2)*2:ceil(ih/2)*2,format=yuv420p','-movflags','+faststart',output],{stdio:['pipe','ignore','inherit']});
let exit=new Promise((resolve,reject)=>ffmpeg.on('exit',code=>code===0?resolve():reject(Error('FFmpeg '+code))));
console.log('Recording dedicated page',seconds,'seconds');
try{
 while((performance.now()-start)/1000<seconds){
  const shot=screencast?null:await call('Page.captureScreenshot',{format:'jpeg',quality:85,fromSurface:true});
  const target=Math.min(Math.ceil(seconds*fps),Math.floor((performance.now()-start)*fps/1000)+1);
  const buffer=screencast?latest:Buffer.from(shot.data,'base64');
  while(frames<target){if(!ffmpeg.stdin.write(buffer))await new Promise(r=>ffmpeg.stdin.once('drain',r));frames++;}
  const remaining=frames/fps*1000-(performance.now()-start);if(remaining>0)await new Promise(r=>setTimeout(r,remaining));
 }
}finally{if(screencast)await call('Page.stopScreencast');socket.close();ffmpeg.stdin.end();await exit;}
await writeFile(output+'.json',JSON.stringify({scope:'real target browser acceptance tab; no desktop or input injection',captureMethod:screencast?'event-driven screencast':'polled screenshot',fps,frames,duration:frames/fps,inputAPIUsed:false},null,2)+'\n');
console.log('Recorded',frames,'frames');
