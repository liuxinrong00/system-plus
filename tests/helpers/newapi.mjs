import { createServer } from 'node:http';

const channelFields = Object.freeze([
  {output:'id',path:['id'],type:'string'},
  {output:'status',path:['status'],type:'integer'},
  {output:'name',path:['name'],type:'string'},
  {output:'provider',path:['provider'],type:'string'},
  {output:'weight',path:['weight'],type:'integer'},
  {output:'models',path:['models'],type:'stringArray'},
  {output:'group',path:['group'],type:'string'},
]);
const objectResponse=(fields)=>({envelope:{kind:'bare'},shape:{kind:'object',fields},outcomes:[]});
const collectionResponse=(fields)=>({envelope:{kind:'bare'},shape:{kind:'collection',item:{fields}},outcomes:[]});

export function testCapabilityProfile() {
  return {
    schemaVersion:1,
    profileId:'system-plus-test-profile',
    targetVersion:'test-1',
    writesEnabled:true,
    writeProof:{statusProbe:true,channelProbe:true,disabledSandboxProbe:true},
    compatibility:{statusField:'version',acceptedValues:['test-1']},
    channel:{idField:'id',statusField:'status',disabledValue:0,enabledValue:1,comparisonFields:['id','status','name','provider','weight','models','group']},
    capabilities:{
      status:{response:objectResponse([{output:'version',path:['version'],type:'string'}]),query:[]},
      channels:{response:collectionResponse(channelFields),query:[]},
      queryChannel:{request:{method:'GET',path:'/api/channel/{channelId}',pathParams:[{input:'channelId',placeholder:'channelId',type:'string',required:true}],query:[],body:[],constants:[]},response:objectResponse(channelFields)},
      createDisabled:{request:{method:'POST',path:'/api/channel',pathParams:[],query:[],body:[
        {input:'name',path:['name'],type:'string',required:true,sensitive:false},
        {input:'provider',path:['provider'],type:'string',required:true,sensitive:false},
        {input:'key',path:['key'],type:'secret',required:true,sensitive:true},
        {input:'weight',path:['weight'],type:'integer',required:true,sensitive:false},
        {input:'models',path:['models'],type:'stringArray',required:true,sensitive:false},
        {input:'group',path:['group'],type:'string',required:true,sensitive:false},
      ],constants:[]},response:objectResponse([{output:'id',path:['id'],type:'string'}]),idField:'id',disabled:{path:['status'],value:0}},
      updateChannel:{request:{method:'POST',path:'/api/channel/{channelId}',pathParams:[{input:'channelId',placeholder:'channelId',type:'string',required:true}],query:[],body:[{input:'enabled',path:['status'],type:'integer',required:false,sensitive:false},{input:'name',path:['name'],type:'string',required:false,sensitive:false},{input:'provider',path:['provider'],type:'string',required:false,sensitive:false},{input:'weight',path:['weight'],type:'integer',required:false,sensitive:false},{input:'models',path:['models'],type:'stringArray',required:false,sensitive:false},{input:'group',path:['group'],type:'string',required:false,sensitive:false}],constants:[]},response:objectResponse([{output:'id',path:['id'],type:'string'}]),stateInput:{input:'enabled',enabledValue:1,disabledValue:0}},
    },
  };
}

async function readJson(req) {
  const chunks=[];
  for await(const chunk of req)chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

export async function startMockNewApi() {
  const state={channels:new Map(),requests:[],createCalls:0,updateCalls:0,statusCalls:0,statusControl:null,ambiguousNextCreate:false,nextCreateFailure:null,nextId:1};
  const server=createServer(async(req,res)=>{
    state.requests.push({method:req.method,path:req.url,authorization:req.headers.authorization,newApiUser:req.headers['new-api-user'],host:req.headers.host,serverName:req.socket.servername??null});
    res.setHeader('Content-Type','application/json');
    if(req.method==='GET'&&req.url==='/api/status'){
      state.statusCalls+=1;
      const control=state.statusControl;
      if(control?.delayMs)await new Promise((resolve)=>setTimeout(resolve,control.delayMs));
      if(control?.destroy===true){req.socket.destroy();return;}
      if(Number.isInteger(control?.status))res.statusCode=control.status;
      if(control?.raw!==undefined){res.end(control.raw);return;}
      res.end(JSON.stringify(control?.body??{version:'test-1'}));return;
    }
    if(req.method==='GET'&&req.url==='/api/channel/'){res.end(JSON.stringify([...state.channels.values()]));return;}
    const match=/^\/api\/channel\/([^/]+)$/.exec(req.url);
    if(req.method==='GET'&&match){const channel=state.channels.get(decodeURIComponent(match[1]));if(!channel){res.statusCode=404;res.end('{}');return;}res.end(JSON.stringify(channel));return;}
    if(req.method==='POST'&&req.url==='/api/channel'){
      const body=await readJson(req);state.createCalls+=1;const failure=state.nextCreateFailure;state.nextCreateFailure=null;
      const id=String(state.nextId++),channel={id,status:body.status,name:body.name,provider:body.provider,weight:body.weight,models:body.models,group:body.group};
      if(!failure||failure.commit===true)state.channels.set(id,channel);
      if(failure){
        if(failure.status){res.statusCode=failure.status;if(failure.retryAfter)res.setHeader('Retry-After',failure.retryAfter);res.end(JSON.stringify(failure.body??{}));return;}
        if(failure.raw!==undefined){res.end(failure.raw);return;}
        if(failure.oversized){res.end(JSON.stringify({padding:'x'.repeat(failure.oversized)}));return;}
        if(failure.delayMs){await new Promise((resolve)=>setTimeout(resolve,failure.delayMs));res.end(JSON.stringify({id}));return;}
      }
      if(state.ambiguousNextCreate){state.ambiguousNextCreate=false;req.socket.destroy();return;}
      res.end(JSON.stringify({id}));return;
    }
    if(req.method==='POST'&&match){const id=decodeURIComponent(match[1]),channel=state.channels.get(id);if(!channel){res.statusCode=404;res.end('{}');return;}const body=await readJson(req);state.updateCalls+=1;Object.assign(channel,body);res.end(JSON.stringify({id}));return;}
    res.statusCode=404;res.end('{}');
  });
  await new Promise((resolve)=>server.listen(0,'127.0.0.1',resolve));
  const port=server.address().port;
  return {state,baseUrl:`http://127.0.0.1:${port}/`,close:()=>new Promise((resolve)=>server.close(resolve))};
}
