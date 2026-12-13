#!/usr/bin/env node
// CDP only prepares/reads the dedicated acceptance page. Keyboard and measured
// mouse events must come from the dongle; no CDP key/text/click API exists here.
const action=process.argv[2]??'inspect';
if(!['inspect','start','mouse','snapshot','stop','text-focus','neutral-focus'].includes(action))throw Error('Unknown action');
const pages=await(await fetch('http://127.0.0.1:18712/json/list',{signal:AbortSignal.timeout(3000)})).json();
const page=pages.find(p=>p.type==='page'&&p.url.startsWith('http://192.168.10.40:18711/'));
if(!page)throw Error('Dedicated LAN acceptance page is not open');
const socket=new WebSocket(page.webSocketDebuggerUrl);
await new Promise((resolve,reject)=>{socket.addEventListener('open',resolve,{once:true});socket.addEventListener('error',reject,{once:true});setTimeout(()=>reject(Error('CDP connection timeout')),3000).unref();});
let id=0;const pending=new Map();
socket.addEventListener('message',event=>{const reply=JSON.parse(event.data);const p=pending.get(reply.id);if(!p)return;pending.delete(reply.id);clearTimeout(p.timeout);reply.error?p.reject(Error(JSON.stringify(reply.error))):p.resolve(reply.result);});
function call(method,params={}){return new Promise((resolve,reject)=>{const n=++id;const timeout=setTimeout(()=>{pending.delete(n);reject(Error('CDP call timeout: '+method));},4000);pending.set(n,{resolve,reject,timeout});socket.send(JSON.stringify({id:n,method,params}));});}
async function evaluate(expression){const reply=await call('Runtime.evaluate',{expression,returnByValue:true});if(reply.exceptionDetails)throw Error(JSON.stringify(reply.exceptionDetails));return reply.result.value;}
const snapshot=`({title:document.title,url:location.href,focus:document.hasFocus(),active,typed:field.value,heldKeys:[...held],keyboardPassed:field.value==='wifi-test'&&held.size===0,mousePassed:mousePassed(),heldButtons:[...heldButtons],unpairedButtons:Object.fromEntries(unpairedButtons),mousePairs:[...mousePairs],moves,blurCount,events})`;
try{
 if(action==='start'||action==='mouse'){
  await call('Page.bringToFront');
  if(action==='start')await evaluate(`document.querySelector('#start').click()`);
  else{
   const point=await evaluate(`(()=>{pad.scrollIntoView({block:'center'});const r=pad.getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2}})()`);
   // Physical pointer positioning is handled by windows_acceptance_pointer.mjs
   // and the authenticated dongle, so this action only resets measurements.
   await evaluate(`(()=>{moves=0;down.clear();up.clear();heldButtons.clear();unpairedButtons.clear();mousePairs.clear();record('phase',{name:'physical_dongle_mouse'});refresh()})()`);
  }
  await new Promise(resolve=>setTimeout(resolve,200));
 }
 if(action==='text-focus')await evaluate('field.focus()');
 if(action==='neutral-focus')await evaluate(`(()=>{field.blur();document.body.tabIndex=-1;document.body.focus()})()`);
 if(action==='stop')await evaluate(`(()=>{record('stop',{});active=false})()`);
 console.log(JSON.stringify(await evaluate(snapshot),null,2));
}finally{socket.close();}
