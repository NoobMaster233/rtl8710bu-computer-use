#!/usr/bin/env node
// Read pointer feedback and arrange the dedicated test window. All actual
// pointer motion is sent by the authenticated dongle client, outside this tool.
const action=process.argv[2]??'read';
if(!['prepare','read','reset'].includes(action))throw Error('Unknown action');
const pages=await(await fetch('http://127.0.0.1:18712/json/list',{signal:AbortSignal.timeout(3000)})).json();
const page=pages.find(p=>p.type==='page'&&p.url.startsWith('http://192.168.10.40:18711/'));
if(!page)throw Error('Dedicated acceptance page missing');
const ws=new WebSocket(page.webSocketDebuggerUrl);let id=0;const pending=new Map();
await new Promise((resolve,reject)=>{ws.addEventListener('open',resolve,{once:true});ws.addEventListener('error',reject,{once:true});});
ws.addEventListener('message',e=>{const r=JSON.parse(e.data),p=pending.get(r.id);if(!p)return;pending.delete(r.id);clearTimeout(p.timer);r.error?p.reject(Error(JSON.stringify(r.error))):p.resolve(r.result);});
function call(method,params={}){return new Promise((resolve,reject)=>{const n=++id,timer=setTimeout(()=>reject(Error(method+' timeout')),5000);pending.set(n,{resolve,reject,timer});ws.send(JSON.stringify({id:n,method,params}));});}
async function evaluate(expression){const r=await call('Runtime.evaluate',{expression,returnByValue:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
try{
 if(action==='prepare'){
  const window=await call('Browser.getWindowForTarget',{targetId:page.id});
  await call('Browser.setWindowBounds',{windowId:window.windowId,bounds:{windowState:'maximized'}});
  await call('Page.bringToFront');
  await evaluate(`(()=>{pad.scrollIntoView({block:'center'});window.__physicalPointer=null;if(!window.__pointerObserver){window.__pointerObserver=true;window.addEventListener('pointermove',e=>{window.__physicalPointer={x:e.clientX,y:e.clientY,trusted:e.isTrusted,at:performance.now()}},true)}})()`);
 }
 if(action==='reset')await evaluate(`(()=>{moves=0;down.clear();up.clear();heldButtons.clear();unpairedButtons.clear();mousePairs.clear();record('phase',{name:'physical_dongle_mouse'});refresh()})()`);
 console.log(JSON.stringify(await evaluate(`(()=>{const r=pad.getBoundingClientRect();return{focus:document.hasFocus(),pointer:window.__physicalPointer??null,target:{x:r.x+r.width/2,y:r.y+r.height/2,width:r.width,height:r.height},viewport:{width:innerWidth,height:innerHeight}}})()`)));
}finally{ws.close();}
