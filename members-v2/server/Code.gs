// ERIC v2: isolated prototype. Not deployed. No production writes or mail.
// Script properties: STAGING_PROJECT, STAGING_SIGNER, STAGING_WEB_URL.
// Configure a separate staging Firebase project and least-privilege IAM signer.
function config_(){
  const p=PropertiesService.getScriptProperties();
  const project=p.getProperty('STAGING_PROJECT'), signer=p.getProperty('STAGING_SIGNER'), url=p.getProperty('STAGING_WEB_URL');
  if(!project||project==='eric-members'||!signer||!url||!/^https:\/\//.test(url))throw Error('Isolated staging configuration required');
  return {project,signer,url,p};
}
function digest_(s){return Utilities.base64EncodeWebSafe(Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256,s)).replace(/=+$/,'')}
function random_(){return (Utilities.getUuid()+Utilities.getUuid()+Utilities.getUuid()).replace(/-/g,'')}
function request_(url,method,body){
  const opt={method,headers:{Authorization:'Bearer '+ScriptApp.getOAuthToken()},muteHttpExceptions:true};
  if(body!==undefined){opt.contentType='application/json';opt.payload=JSON.stringify(body)}
  const r=UrlFetchApp.fetch(url,opt);if(r.getResponseCode()<200||r.getResponseCode()>=300)throw Error('Backend request failed: '+r.getResponseCode());return JSON.parse(r.getContentText());
}
function session_(c,id,generation){
  const url='https://firestore.googleapis.com/v1/projects/'+encodeURIComponent(c.project)+'/databases/(default)/documents/v2Sessions/'+encodeURIComponent(id);
  request_(url,'patch',{fields:{generation:{stringValue:generation}}});
}
function member_(c,id){
  if(!/^[A-Za-z0-9_-]{1,128}$/.test(id))throw Error('Invalid identity');
  const d=request_('https://firestore.googleapis.com/v1/projects/'+encodeURIComponent(c.project)+'/databases/(default)/documents/people/'+encodeURIComponent(id),'get').fields||{};
  if(d.active?.booleanValue!==true||!['admin','leader','member','observer'].includes(d.role?.stringValue))throw Error('Inactive identity');
  return {id,role:d.role.stringValue};
}
// Private functions cannot be invoked via google.script.run.
// Owner runs provisioning through a separate editor-only wrapper using staging IDs.
function issueCredential_(id){
  const c=config_();member_(c,id);const lock=LockService.getScriptLock();lock.waitLock(10000);
  try{const secret=random_(),hash=digest_(secret),old=c.p.getProperty('member:'+id);
    const generation=random_();session_(c,id,generation);
    if(old)c.p.deleteProperty('key:'+old);
    c.p.setProperties({['member:'+id]:hash,['key:'+hash]:JSON.stringify({id,generation})});
    return c.url+'#access='+encodeURIComponent(secret);
  }finally{lock.releaseLock()}
}
function revokeCredential_(id){
  const c=config_(),lock=LockService.getScriptLock();lock.waitLock(10000);
  try{session_(c,id,random_());const old=c.p.getProperty('member:'+id);if(old)c.p.deleteProperty('key:'+old);c.p.deleteProperty('member:'+id)}finally{lock.releaseLock()}
}
// Staging rules require the current server-managed session generation on every request.
function exchangeCredential(secret){
  try{
    const c=config_();
    if(typeof secret!=='string'||!/^[a-f0-9]{96}$/i.test(secret))throw Error('Invalid');
    const hash=digest_(secret),lock=LockService.getScriptLock();lock.waitLock(5000);
    let record;
    try{const raw=c.p.getProperty('key:'+hash);if(!raw)throw Error('Invalid');record=JSON.parse(raw);
      if(c.p.getProperty('member:'+record.id)!==hash)throw Error('Invalid');
      const cache=CacheService.getScriptCache(),key='rate:'+hash,n=Number(cache.get(key)||0);
      if(n>=10)throw Error('Rate limit');cache.put(key,String(n+1),60);
    }finally{lock.releaseLock()}
    const m=member_(c,record.id),now=Math.floor(Date.now()/1000);
    const payload={iss:c.signer,sub:c.signer,aud:'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',iat:now,exp:now+300,uid:'v2:'+m.id,claims:{eric_v2:true,person_id:m.id,session_generation:record.generation}};
    const out=request_('https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/'+encodeURIComponent(c.signer)+':signJwt','post',{payload:JSON.stringify(payload)});
    if(!out.signedJwt)throw Error('No token');
    const raw=c.p.getProperty('STAGING_WEB_CONFIG');const web=JSON.parse(raw||'{}');if(web.projectId!==c.project||!web.apiKey)throw Error('Invalid web config');return {ok:true,token:out.signedJwt,web,id:m.id};
  }catch(e){return {ok:false,message:'認証できません。管理者にお問い合わせください。'}}
}
function doGet(){return HtmlService.createHtmlOutputFromFile('Index').setTitle('ERIC v2 staging')}
