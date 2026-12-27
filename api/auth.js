import { createClient } from '@supabase/supabase-js';
import { generateRegistrationOptions, verifyRegistrationResponse, generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';
import { randomBytes, randomUUID, createHash } from 'node:crypto';

const hash = v => createHash('sha256').update(v).digest('hex');
const token = () => randomBytes(32).toString('base64url');
const fail = (status, message) => { throw Object.assign(new Error(message), {status}); };
const value = (req, name) => (req.headers.cookie || '').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1) || '';
const cookie = (name, v, age) => name+'='+v+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+age;
const send = (res, cookies) => res.setHeader('Set-Cookie', cookies);
const unwrap = ({data,error}) => { if(error) { if(error.code==='23505') fail(409,'이미 사용 중인 계정 또는 패스키입니다.'); throw new Error('database operation failed'); } return data; };
const userName = v => { if(typeof v!=='string'||!/^[a-z0-9_-]{3,32}$/.test(v)) fail(400,'가상 계정명은 영문 소문자, 숫자, _ 또는 - 3~32자입니다.'); return v; };
const labelName = v => { if(typeof v!=='string'||!v.trim()||v.length>60) fail(400,'패스키 이름은 1~60자로 입력하세요.'); return v.trim(); };
const isUUID = v => typeof v==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
export default async function handler(req,res){
 res.setHeader('Cache-Control','no-store, private');
 try {
  const origin=process.env.APP_ORIGIN;
  if(!origin || !process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) fail(503,'서버 환경 설정이 필요합니다.');
  const rpID=new URL(origin).hostname;
  const db=createClient(process.env.SUPABASE_URL,process.env.SUPABASE_SERVICE_ROLE_KEY,{auth:{persistSession:false,autoRefreshToken:false}});
  if(req.method!=='POST') {res.setHeader('Allow','POST'); fail(405,'POST 요청만 허용합니다.');}
  if(req.headers.origin!==origin) fail(403,'허용되지 않은 요청 출처입니다.');
  if(!String(req.headers['content-type']||'').startsWith('application/json')) fail(415,'JSON 요청이 필요합니다.');
  const b=typeof req.body==='string'?JSON.parse(req.body):req.body;
  if(!b||typeof b!=='object'||Array.isArray(b)) fail(400,'잘못된 요청입니다.');
  const action=b.action;
  const rawSession=value(req,'__Host-t08_session');
  const sessionHash=rawSession?hash(rawSession):null;
  const session=sessionHash?unwrap(await db.from('t08_sessions').select('*').eq('token_hash',sessionHash).gt('expires_at',new Date().toISOString()).maybeSingle()):null;
  const requireSession=()=>{if(!session) fail(401,'패스키 로그인이 필요합니다.');return session;};
  const credentials=async uid=>unwrap(await db.from('t08_credentials').select('*').eq('user_id',uid).order('created_at'));
  const owner=async uid=>unwrap(await db.from('t08_users').select('id,username').eq('id',uid).single());
  if(action==='status'){
   if(!session)return res.json({authenticated:false});
   return res.json({authenticated:true,user:await owner(session.user_id),credentialId:session.credential_id});
  }
  if(action==='logout'){
   if(sessionHash)unwrap(await db.from('t08_sessions').delete().eq('token_hash',sessionHash));
   send(res,[cookie('__Host-t08_session','',0),cookie('__Host-t08_browser','',0)]);
   return res.json({loggedOut:true});
  }
  if(action==='notes'){
   const s=requireSession();
   const notes=unwrap(await db.from('t08_notes').select('id,title,body').eq('user_id',s.user_id).order('title'));
   return res.json({user:await owner(s.user_id),notes});
  }
  if(action==='note'){
   const s=requireSession();
   if(!isUUID(b.id)) fail(400,'자료 ID가 올바르지 않습니다.');
   const note=unwrap(await db.from('t08_notes').select('id,title,body').eq('user_id',s.user_id).eq('id',b.id).maybeSingle());
   if(!note)fail(403,'다른 계정의 자료는 열 수 없습니다.');
   return res.json({note});
  }
  if(action==='list'){
   const s=requireSession();
   return res.json({credentials:(await credentials(s.user_id)).map(c=>({id:c.id,label:c.label,createdAt:c.created_at,publicKey:c.public_key,counter:c.counter,transports:c.transports}))});
  }
  if(action==='remove'){
   const s=requireSession();
   if(typeof b.id!=='string')fail(400,'패스키 ID가 필요합니다.');
   const result=unwrap(await db.rpc('t08_remove',{p_user:s.user_id,p_id:b.id,p_session:sessionHash}));
   if(result==='last')fail(409,'마지막 패스키는 삭제할 수 없습니다. 모두 분실하면 복구할 수 없습니다.');
   if(result!=='ok')fail(result==='unauthorized'?401:403,'패스키 삭제 권한이 없습니다.');
   if(b.id===s.credential_id)send(res,[cookie('__Host-t08_session','',0)]);
   return res.json({removed:true});
  }
  if(action==='register-options'||action==='login-options'){
   const register=action==='register-options';
   const add=register&&b.add===true;
   let uid, username, label, list=[];
   if(add){const s=requireSession();const u=await owner(s.user_id);uid=u.id;username=u.username;list=await credentials(uid);}
   else{
    username=userName(b.username);
    const u=unwrap(await db.from('t08_users').select('id,username').eq('username',username).maybeSingle());
    if(register){if(session)fail(409,'새 계정을 등록하려면 로그아웃하세요.');if(u)fail(409,'기존 계정에는 로그인 후 패스키를 추가하세요.');uid=randomUUID();}
    else {if(!u)fail(401,'계정 또는 패스키를 확인하세요.');uid=u.id;list=await credentials(uid);if(!list.length)fail(401,'등록된 패스키가 없습니다.');}
   }
   if(register)label=labelName(b.label);
   const options=register?await generateRegistrationOptions({rpName:'ALEPH T08',rpID,userName:username,userID:Buffer.from(uid,'utf8'),attestationType:'none',excludeCredentials:list.map(c=>({id:c.id,transports:c.transports})),authenticatorSelection:{residentKey:'required',userVerification:'required'}}):await generateAuthenticationOptions({rpID,userVerification:'required',allowCredentials:list.map(c=>({id:c.id,transports:c.transports}))});
   const browser=value(req,'__Host-t08_browser')||token();
   const challengeId=randomUUID();
   unwrap(await db.from('t08_challenges').insert({id:challengeId,browser_hash:hash(browser),kind:register?'register':'login',challenge:options.challenge,user_id:uid,username,label:label||null,session_hash:add?sessionHash:null,expires_at:new Date(Date.now()+180000).toISOString()}));
   send(res,[cookie('__Host-t08_browser',browser,600)]);
   return res.json({challengeId,options});
  }
  if(action==='cancel'){
   const browser=value(req,'__Host-t08_browser');
   if(browser&&isUUID(b.challengeId))unwrap(await db.from('t08_challenges').delete().eq('id',b.challengeId).eq('browser_hash',hash(browser)));
   return res.json({cancelled:true});
  }
  if(action==='register-verify'||action==='login-verify'){
   const register=action==='register-verify';
   const browser=value(req,'__Host-t08_browser');
   if(!browser||!isUUID(b.challengeId))fail(401,'유효한 챌린지가 없습니다.');
   // DELETE RETURNING atomically consumes the challenge even if verification fails.
   const c=unwrap(await db.from('t08_challenges').delete().eq('id',b.challengeId).eq('browser_hash',hash(browser)).eq('kind',register?'register':'login').gt('expires_at',new Date().toISOString()).select('*').maybeSingle());
   if(!c)fail(401,'챌린지가 만료되었거나 이미 사용되었습니다.');
   if(!b.response||typeof b.response.id!=='string')fail(400,'인증 응답이 필요합니다.');
   const common={response:b.response,expectedChallenge:c.challenge,expectedOrigin:origin,expectedRPID:rpID,requireUserVerification:true};
   if(register){
    if(c.session_hash&&(!session||sessionHash!==c.session_hash||session.user_id!==c.user_id))fail(401,'패스키 추가 권한이 없습니다.');
    let result;try{result=await verifyRegistrationResponse(common);}catch{fail(401,'패스키 등록 검증 실패');}
    if(!result.verified||!result.registrationInfo)fail(401,'패스키 등록 검증 실패');
    const k=result.registrationInfo.credential;
    const ok=unwrap(await db.rpc('t08_register',{p_user:c.user_id,p_username:c.username,p_session:c.session_hash,p_id:k.id,p_key:Buffer.from(k.publicKey).toString('base64url'),p_counter:k.counter,p_label:c.label,p_transports:k.transports||[]}));
    if(!ok)fail(401,'패스키 등록 권한이 없습니다.');
    return res.json({verified:true,credentialId:k.id,publicKey:Buffer.from(k.publicKey).toString('base64url')});
   }
   const k=unwrap(await db.from('t08_credentials').select('*').eq('id',b.response.id).eq('user_id',c.user_id).maybeSingle());
   if(!k)fail(401,'등록되지 않았거나 삭제된 패스키입니다.');
   let result;try{result=await verifyAuthenticationResponse({...common,credential:{id:k.id,publicKey:Buffer.from(k.public_key,'base64url'),counter:Number(k.counter),transports:k.transports}});}catch{fail(401,'공개키 서명 검증 실패');}
   if(!result.verified)fail(401,'공개키 서명 검증 실패');
   const next=token();
   const ok=unwrap(await db.rpc('t08_login',{p_user:c.user_id,p_id:k.id,p_old:k.counter,p_new:result.authenticationInfo.newCounter,p_hash:hash(next)}));
   if(!ok)fail(401,'패스키 상태가 변경되었습니다. 다시 로그인하세요.');
   if(sessionHash)unwrap(await db.from('t08_sessions').delete().eq('token_hash',sessionHash));
   send(res,[cookie('__Host-t08_session',next,3600)]);
   return res.json({verified:true,username:c.username});
  }
  fail(400,'지원하지 않는 요청입니다.');
 }catch(e){return res.status(e.status||500).json({error:e.status?e.message:'서버 오류가 발생했습니다.'});}
}
