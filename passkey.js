const ui=document.querySelector('#auth-ui'), status=document.querySelector('#auth-status'), data=document.querySelector('#private-data');
const say=t=>status.textContent=t;
const node=(tag,text,parent)=>{const n=document.createElement(tag);n.textContent=text;parent.append(n);return n;};
const audit=[];
async function api(action,body={}){
 const request={action,...body};
 const response=await fetch('/api/auth',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(request),cache:'no-store'});
 const result=await response.json();
 audit.push({at:new Date().toISOString(),request,status:response.status,response:result});
 if(!response.ok)throw Object.assign(new Error(result.error||'요청 실패'),{status:response.status});
 return result;
}
function decode(s){return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));}
function encode(b){return b==null?null:btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function options(o,reg){
 const p={...o,challenge:decode(o.challenge)};
 if(reg){p.user={...o.user,id:decode(o.user.id)};p.excludeCredentials=(o.excludeCredentials||[]).map(x=>({...x,id:decode(x.id)}));}
 else p.allowCredentials=(o.allowCredentials||[]).map(x=>({...x,id:decode(x.id)}));
 return p;
}
function serialize(c,reg){
 const r=c.response;
 const response={clientDataJSON:encode(r.clientDataJSON)};
 if(reg){response.attestationObject=encode(r.attestationObject);response.transports=r.getTransports?.()||[];}
 else {response.authenticatorData=encode(r.authenticatorData);response.signature=encode(r.signature);response.userHandle=encode(r.userHandle);}
 return {id:c.id,rawId:encode(c.rawId),type:c.type,response,clientExtensionResults:c.getClientExtensionResults(),authenticatorAttachment:c.authenticatorAttachment};
}
let busy=false;
function button(label,fn,parent=ui){
 const b=node('button',label,parent);b.type='button';b.style.cssText='padding:8px 12px;margin:5px;border:1px solid #0f294a;border-radius:6px;background:#fff;color:#0f294a;cursor:pointer';
 b.onclick=async()=>{if(busy)return;busy=true;try{await fn();}catch(e){say(e.message);}finally{busy=false;}};return b;
}
function input(label,parent){const l=node('label',label,parent);const i=document.createElement('input');i.type='text';i.autocomplete='off';i.maxLength=60;i.style.cssText='display:block;padding:8px;margin:4px 0 8px;max-width:100%';l.append(i);return i;}
async function ceremony(reg,fields){
 if(!window.PublicKeyCredential||!navigator.credentials)throw new Error('이 브라우저는 패스키를 지원하지 않습니다.');
 const {challengeId,options:o}=await api(reg?'register-options':'login-options',fields);
 let credential;
 try{credential=await (reg?navigator.credentials.create({publicKey:options(o,true)}):navigator.credentials.get({publicKey:options(o,false)}));if(!credential)throw new Error('cancelled');}
 catch(e){await api('cancel',{challengeId}).catch(()=>{});throw new Error('패스키 인증을 취소했거나 기기 인증에 실패했습니다. 등록 정보는 저장되지 않습니다.');}
 await api(reg?'register-verify':'login-verify',{challengeId,response:serialize(credential,reg)});
 await refresh();
 say(reg?'패스키 등록 완료. 최초 등록 후에는 패스키로 로그인하세요.':'패스키 로그인 성공');
}
async function refresh(){
 ui.replaceChildren();data.replaceChildren();
 const s=await api('status');
 if(!s.authenticated){
  node('p','잠금 상태 · 패스키로 로그인해야 자료를 열 수 있습니다.',ui);
  const u=input('가상 계정명 (영문 소문자, 숫자, _ 또는 -)',ui), l=input('등록할 패스키 이름 (예: 연습용 키 1)',ui);
  button('새 계정 패스키 등록',()=>ceremony(true,{username:u.value.trim(),label:l.value}));
  button('패스키 로그인',()=>ceremony(false,{username:u.value.trim()}));
 }else{
  node('h3','인증됨 · '+s.user.username,ui);
  button('로그아웃',async()=>{await api('logout');await refresh();say('로그아웃 완료');});
  const l=input('추가 패스키 이름',ui);
  button('패스키 추가 등록',()=>ceremony(true,{add:true,label:l.value}));
  node('p','마지막 패스키 삭제는 금지됩니다. 모든 패스키를 잃으면 복구할 수 없습니다.',ui);
  const {credentials}=await api('list');
  node('h3','등록한 패스키 '+credentials.length+'개',ui);
  for(const k of credentials){
   const row=node('div','',ui);
   node('p',k.label+' · '+new Date(k.createdAt).toLocaleString('ko-KR'),row);
   const details=node('details','',row);node('summary','서버에 저장된 공개키 및 자격 증명 ID',details);
   const code=node('pre',JSON.stringify(k,null,2),details);code.style.cssText='white-space:pre-wrap;overflow-wrap:anywhere';
   button('삭제',async()=>{if(!confirm('이 패스키를 삭제할까요?'))return;await api('remove',{id:k.id});await refresh();say('패스키 삭제 완료');},row);
  }
  const {notes}=await api('notes');
  node('h3','가상 비공개 자료',data);
  for(const n of notes){const d=node('article','',data);node('h3',n.title,d);node('p',n.body,d);}
 }
 button('검증 기록 JSON 저장',()=>{
  const url=URL.createObjectURL(new Blob([JSON.stringify(audit,null,2)],{type:'application/json'}));
  const a=document.createElement('a');a.href=url;a.download='t08-audit.json';a.click();URL.revokeObjectURL(url);
 });
}
refresh().catch(e=>say(e.message));
