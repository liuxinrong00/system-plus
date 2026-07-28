import { createApiClient, loginProblemPresentation } from './api.mjs';
import { decodeSession, mergeRenderableSessionDeadlines } from './contracts.mjs';
import { classifyHttpProblem, formatUtc } from './state.mjs';
const app = globalThis.document?.querySelector?.('#app') ?? null;
const client = app === null ? null : createApiClient();
let session = null;
const routes = ['/overview','/instances','/pools','/members','/health','/drift','/alerts','/operations','/jobs','/audit'];
const NAVIGATION_LABELS = Object.freeze({ '/overview': '概览', '/instances': '实例', '/pools': '资源池', '/members': '成员', '/health': '健康状态', '/drift': '偏差', '/alerts': '告警', '/operations': '操作', '/jobs': '任务', '/audit': '审计' });
const PAGE_TITLES = Object.freeze({ '/overview': '概览', '/instances': '实例', '/pools': '资源池', '/members': '成员', '/health': '健康状态', '/drift': '偏差', '/alerts': '告警', '/operations': '操作', '/jobs': '任务', '/audit': '审计' });
const SECTION_TITLES = Object.freeze({ Pools: '资源池', Members: '成员', Operations: '操作', Alerts: '告警' });
const COLUMN_LABELS = Object.freeze({ name: '名称', targetGroup: '目标组', status: '状态', instanceAlias: '实例', poolName: '资源池', provider: '提供方', lifecycle: '生命周期', desiredEnabled: '期望启用状态', type: '类型', state: '状态', requester: '请求人', planHash: '计划哈希', severity: '严重级别', summaryCode: '摘要' });
/**
 * Keep login submission disabled for the exact bounded server retry window.
 * @param {{disabled: boolean, textContent: string}} button
 * @param {{isConnected: boolean}} form
 * @param {unknown} retryAfterMs
 * @param {(callback: () => void, delay: number) => unknown} schedule
 */
export function scheduleLoginRetry(button, form, retryAfterMs, schedule = globalThis.setTimeout) {
  if (!Number.isSafeInteger(retryAfterMs) || retryAfterMs < 1) return false;
  if (button === null || typeof button !== 'object' || form === null || typeof form !== 'object'
      || typeof schedule !== 'function') throw new TypeError('Login retry controls are invalid.');
  button.disabled=true;
  button.textContent=`${Math.ceil(retryAfterMs/1_000)} 秒后重试`;
  schedule(()=>{
    if(!form.isConnected)return;
    button.textContent='登录';
    button.disabled=false;
  },retryAfterMs);
  return true;
}
function el(tag,text,attrs={}) { const node=document.createElement(tag); if(text!==undefined) node.textContent=text; for(const [k,v] of Object.entries(attrs)) node.setAttribute(k,v); return node; }
function applySessionDeadlines(deadlines) {
  if(session!==null&&deadlines!==null)session=mergeRenderableSessionDeadlines(session,deadlines);
}
async function api(path,options={}) {
  try{
    const response=await client.requestJson(`/api/v1${path}`,options);
    applySessionDeadlines(response.sessionDeadlines);
    return response.data;
  }catch(error){
    applySessionDeadlines(error.sessionDeadlines??null);
    throw error;
  }
}
function acceptSession(value) {
  const decoded=decodeSession(value);
  client.setCsrfToken(decoded.csrfToken);
  session=Object.freeze({ user:decoded.user, expiresAt:decoded.expiresAt, absoluteExpiresAt:decoded.absoluteExpiresAt });
}
async function signOut(button,status) {
  if(button.disabled)return;
  button.disabled=true;
  status.textContent='';
  try{
    await client.logout();
    session=null;
    history.pushState({},'','/login');
    await login();
  }catch(error){
    const presentation=classifyHttpProblem(error.status??0,error.code);
    status.textContent=presentation.message;
  }finally{
    button.disabled=false;
  }
}
function layout(content) {
  app.replaceChildren();
  const nav=el('nav', undefined, { 'aria-label': '主导航', class: 'nav' });
  nav.append(el('h1','System Plus'));
  for(const route of routes){
    const link=el('a',NAVIGATION_LABELS[route],{href:route});
    if(location.pathname===route)link.setAttribute('aria-current','page');
    link.addEventListener('click',(event)=>{event.preventDefault();history.pushState({},'',route);render();});
    nav.append(link);
  }
  if(session){
    const summary=el('section',undefined,{class:'session-summary','aria-label':'当前会话'});
    summary.append(
      el('strong',session.user.displayName),
      el('p',`空闲到期：${formatUtc(session.expiresAt)}`),
      el('p',`绝对到期：${formatUtc(session.absoluteExpiresAt)}`),
    );
    const status=el('p','',{class:'error',role:'status','aria-live':'polite'});
    const button=el('button','退出登录',{type:'button'});
    button.addEventListener('click',()=>signOut(button,status));
    summary.append(button,status);
    nav.append(summary);
  }
  const main=el('main',undefined,{id:'main',class:'main'});
  main.append(content);
  app.append(nav,main);
}
function heading(title,description){const header=el('header');header.append(el('h1',title,{tabindex:'-1'}),el('p',description));return header;}
function table(rows,columns){const tableNode=el('table'),head=el('thead'),header=el('tr');for(const [key,label] of columns)header.append(el('th', COLUMN_LABELS[key] ?? label, { scope: 'col' }));head.append(header);const body=el('tbody');for(const row of rows){const tr=el('tr');for(const [key] of columns)tr.append(el('td',String(row[key]??'未知')));body.append(tr);}tableNode.append(head,body);return tableNode;}
async function login() {
  app.replaceChildren();
  const form=el('form',undefined,{class:'login panel'});
  form.append(el('h1','登录'));
  for(const [name,label,type] of [['username','用户名','text'],['password','密码','password'],['totp','身份验证器代码','text']]){
    const line=el('label',label);
    line.append(el('input',undefined,{name,type,required:'',autocomplete:type==='password'?'current-password':'off'}));
    form.append(line);
  }
  const error=el('p','',{class:'error',role:'alert','aria-live':'polite'});
  const button=el('button','登录',{type:'submit'});
  form.append(error,button);
  form.addEventListener('submit',async(event)=>{
    event.preventDefault();
    if(button.disabled)return;
    error.textContent='';
    error.removeAttribute('data-state');
    form.removeAttribute('data-state');
    button.disabled=true;
    form.setAttribute('aria-busy','true');
    const credentials=Object.fromEntries(new FormData(form));
    let retryScheduled=false;
    try{
      const pending=api('/auth/login',{method:'POST',body:credentials});
      form.reset();
      credentials.password='';
      credentials.totp='';
      acceptSession(await pending);
      history.pushState({},'','/overview');
      await render();
    }catch(problem){
      const presentation=loginProblemPresentation(problem);
      error.textContent=presentation.message;
      error.setAttribute('data-state',presentation.key);
      form.setAttribute('data-state',presentation.key);
      retryScheduled=scheduleLoginRetry(button,form,presentation.retryAfterMs);
    }finally{
      if(!retryScheduled){button.textContent='登录';button.disabled=false;}
      form.removeAttribute('aria-busy');
    }
  });
  app.append(form);
}
async function render() {
  if(!session){
    try{
      acceptSession(await api('/auth/session'));
    }catch{
      await login();
      return;
    }
  }
  const path=location.pathname==='/'?'/overview':location.pathname;
  let data;
  try{
    data=await api(path==='/overview'?'/dashboard':path);
  }catch(error){
    if(error.status===401){
      session=null;
      client.clearCsrfToken();
      await login();
      return;
    }
    data={error:true,code:error.code,status:error.status};
  }
  const section=el('section');
  section.append(heading(PAGE_TITLES[path] ?? PAGE_TITLES['/overview'],'已标准化、可审计且可安全显示的证据。'));
  if(data.error){
    const presentation=classifyHttpProblem(data.status??0,data.code);
    const notice=el('section',undefined,{class:`notice ${presentation.tone}`,'data-state':presentation.key,role:'status'});
    notice.append(el('h2',presentation.title),el('p',presentation.message));
    section.append(notice);
    layout(section);
    return;
  }
  if(path==='/overview'){
    section.append(el('div',`审计链：${data.audit?.valid ? '有效' : '无效'}`,{class:'notice'}));
    for(const [name,rows,columns] of [
      ['Pools',data.pools??[],[['name','Name'],['targetGroup','Target group'],['status','Status'],['instanceAlias','Instance']]],
      ['Members',data.members??[],[['poolName','Pool'],['provider','Provider'],['lifecycle','Lifecycle'],['desiredEnabled','Desired enabled']]],
      ['Operations',data.operations??[],[['type','Type'],['state','State'],['requester','Requester'],['planHash','Plan hash']]],
      ['Alerts',data.alerts??[],[['severity','Severity'],['status','Status'],['summaryCode','Summary']]],
    ]){
      const panel=el('section',undefined,{class:'panel'});
      panel.append(el('h2',SECTION_TITLES[name]??name),rows.length?table(rows,columns):el('p','暂无当前记录。'));
      section.append(panel);
    }
  }else{
    const rows=Array.isArray(data)?data:data.items??[];
    const columns=Object.keys(rows[0]??{}).filter((key)=>!key.toLowerCase().includes('fingerprint')&&!key.toLowerCase().includes('mask')).slice(0,8).map((key)=>[key,key]);
    section.append(rows.length?table(rows,columns):el('p','没有符合此视图的记录。'));
  }
  layout(section);
  document.querySelector('h1')?.focus();
}
if(app!==null){globalThis.window.addEventListener('popstate',render);render();}
