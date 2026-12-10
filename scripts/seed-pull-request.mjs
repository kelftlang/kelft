import {seedDecision} from './seed-policy.mjs';
import {linuxTarget,proofPath,withSeedOverlay} from './seed-relink.mjs';
import {validateReview} from './release-contracts.mjs';
// Only this maintenance job receives repository write permissions.
import fs from 'node:fs';import path from 'node:path';import {createHash} from 'node:crypto';import {pathToFileURL} from 'node:url';
import {root,readJSON,json,sha256,requireThat,safeFile,options} from './common.mjs';import {snapshot,TARGETS} from './release-contracts.mjs';
import os from 'node:os';
import {adoptCompiler,loadBaseline} from './release-baseline.mjs';
import {verifyRefreshObligations} from './seed-update.mjs';
import {refreshContext} from './seed-refresh.mjs';import {validateUpdate,deriveFiles,hash,allowedUpdate,obligationInputs} from './seed-update.mjs';import {authenticateRemoteArtifact} from './release-artifact.mjs';
export const seedOnlyPaths=(names,targets=TARGETS)=>names.length>0&&names.every(name=>seedDecision('metadata',name)==='allow'||targets.some(target=>allowedUpdate(name,target)));
const oid=bytes=>createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex');
export function maintenanceClient(token,fetcher=fetch){requireThat(token,'GitHub token required');return async(method,route,body,{missing=false}={})=>{requireThat(route.startsWith('/repos/kelftlang/kelft/'),'Unexpected maintenance API audience');const response=await fetcher('https://api.github.com'+route,{method,headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28',...(body===undefined?{}:{'Content-Type':'application/json'})},...(body===undefined?{}:{body:JSON.stringify(body)})});if(missing&&response.status===404)return null;if(!response.ok)throw Object.assign(Error('Seed PR API failed: '+method+' '+route+' ('+response.status+')'),{status:response.status});return response.status===204?null:response.json();};}
export function assembleReviewedRefresh(directory,updates,reports) {
 const changedSeeds=reports.filter(report=>report.files.length);
 if(updates.size) deriveFiles(directory,updates,changedSeeds);
 const document=name=>updates.has(name)?JSON.parse(updates.get(name).data):readJSON(safeFile(directory,name));
 const review=document('release-review.json'),publication=document('.publication.json');
 const set=(name,data)=>{
  const row=publication.files.find(item=>item.path===name);
  requireThat(row,'Uninventoried relink destination: '+name);
  updates.set(name,{data,mode:0o644});
  Object.assign(row,{bytes:data.length,sha256:sha256(data)});
 };
 let changed=false;
 for(const {target,evidence} of reports){
  if(!evidence.relink)continue;
  const entry=review.relink.find(row=>row.target===target);
  requireThat(linuxTarget(target)&&entry?.status==='passed'&&entry.evidence===proofPath(target)&&evidence.relink.proof?.target===target,
   'Relink report target or review destination differs: '+target);
  const data=json(evidence.relink.proof);
  requireThat(data.length<=32768,'Relink report exceeds bound');
  set(entry.evidence,data);
  Object.assign(entry,{evidenceSHA256:sha256(data),procedureSHA256:evidence.relink.procedureSHA256});
  changed=true;
 }
 if(changed){
  set('release-review.json',json(review));
  updates.set('.publication.json',{data:json({...publication,sourceDirty:true}),mode:0o644});
 }
 const check=view=>validateReview(review,view,{publication:true});
 if(updates.size)withSeedOverlay(directory,updates,check);
 else check(directory);
 return updates;
}
export async function createSeedPR({api,directory=root,updates,reports,context,transports=[],assembled=false}){
 requireThat(['dev','main'].includes(context.baseBranch)&&/^[a-f0-9]{40}$/.test(context.sourceCommit),'Exact seed PR branch required');if(updates.size===0)return {status:'no-op',reason:'Seed components already match; no commit or PR created'};
 const base='/repos/kelftlang/kelft',ref=await api('GET',base+'/git/ref/heads/'+context.baseBranch),head=ref.object?.sha;requireThat(ref.ref==='refs/heads/'+context.baseBranch&&/^[a-f0-9]{40}$/.test(head),'Destination branch identity differs');
 const commit=await api('GET',base+'/git/commits/'+head),tree=await api('GET',base+'/git/trees/'+commit.tree.sha+'?recursive=1');requireThat(!tree.truncated&&Array.isArray(tree.tree),'Destination tree exceeds bound');const files=new Map(tree.tree.filter(row=>row.type!=='tree').map(row=>[row.path,row]));
 const getJSON=async name=>{const row=await api('GET',base+'/contents/'+name+'?ref='+head);requireThat(row.encoding==='base64'&&row.content.length<6<<20,'Destination metadata bound');const bytes=Buffer.from(row.content,'base64');requireThat(oid(bytes)===files.get(name)?.sha,'Destination metadata differs');return JSON.parse(bytes);};
 const current=readJSON(path.join(directory,'.publication.json')),obligations=new Set(obligationInputs(current.files).map(row=>row.path)),changed=new Set(updates.keys()),relevant=current.files.filter(row=>obligations.has(row.path)||/^host\/(?:driver|native|scripts)\//.test(row.path)||/^(selfhost|stdlib)\/.+\.kelft$/.test(row.path)||/^scripts\/.+\.mjs$/.test(row.path)||row.path.startsWith('maintenance/')||['.github/workflows/release.yml','release-inputs.json'].includes(row.path)||row.path==='release.json'||reports.some(report=>row.path.startsWith('bootstrap/'+report.target+'/')));
 let alreadyApplied=true;for(const [name,value]of updates)if(value?files.get(name)?.sha!==oid(value.data):files.has(name))alreadyApplied=false;
 for(const row of relevant){if(changed.has(row.path)&&alreadyApplied)continue;const expected=oid(fs.readFileSync(safeFile(directory,row.path)));requireThat(files.get(row.path)?.sha===expected,'Relevant destination drift: '+row.path);}
 if(alreadyApplied)return {status:'no-op',reason:'Seed delta is already present on '+context.baseBranch};
 // Derived metadata starts from the latest base, preserving unrelated updates.
 const metadata={publication:await getJSON('.publication.json'),assets:await getJSON('bootstrap/assets.json'),allowlist:await getJSON('publication.json'),review:await getJSON('release-review.json'),seedIndex:await getJSON('bootstrap/seeds.json')};
 requireThat(hash(metadata.review.trademarkTransition??null)===hash(readJSON(path.join(directory,'release-review.json')).trademarkTransition??null),'Trademark review drifted on destination');
 requireThat(hash(obligationInputs(metadata.publication.files))===hash(obligationInputs(current.files)),'Dependency review inputs drifted on destination');requireThat(metadata.review.subjects.every(row=>row.decision==='satisfied')&&metadata.review.components?.every(row=>row.decision==='satisfied')&&metadata.review.relink?.every(row=>row.status==='passed'),'Unresolved dependency review on destination');
 for(const report of reports)requireThat(report.sourceCommit===context.sourceCommit&&report.baseBranch===context.baseBranch,'Refresh source or PR target differs');
 if(assembled)requireThat(head===context.sourceCommit,'Destination moved since assembled publication review');
 else deriveFiles(directory,updates,reports,metadata);
 const proofs=new Set(reports.filter(row=>linuxTarget(row.target)&&row.evidence.relink).map(row=>proofPath(row.target)));
 requireThat(seedOnlyPaths([...updates.keys()].filter(name=>!proofs.has(name)),reports.map(row=>row.target)),'Unexpected PR file set');
 const desired=new Map(files),entries=[];for(const [name,value]of updates){if(value){const sha=oid(value.data),mode=files.get(name)?.mode??(value.mode===0o755?'100755':'100644');requireThat(['100644','100755'].includes(mode),'Non-regular seed destination');if(files.get(name)?.sha===sha&&files.get(name)?.mode===mode)continue;entries.push({path:name,mode,type:'blob',sha,data:value.data});desired.set(name,{path:name,mode,type:'blob',sha});}else if(files.has(name)){entries.push({path:name,mode:files.get(name).mode,type:'blob',sha:null});desired.delete(name);}}
 if(!entries.length)return {status:'no-op'};const key=hash({base:head,files:entries.map(({data,...row})=>row)}).slice(7),branch='automation/refresh-seeds/'+context.baseBranch+'/'+key.slice(0,24),branchRoute=base+'/git/ref/heads/'+branch;
 const compareTree=async sha=>{const record=await api('GET',base+'/git/commits/'+sha);requireThat(record.verification?.verified===true&&record.verification.reason==='valid'&&record.parents?.length===1&&record.parents[0].sha===head,'Seed bot commit signature or parent differs');const readback=await api('GET',base+'/git/trees/'+record.tree.sha+'?recursive=1');requireThat(!readback.truncated,'Seed tree readback bound');const actual=new Map(readback.tree.filter(row=>row.type!=='tree').map(row=>[row.path,row]));requireThat(actual.size===desired.size&&[...desired].every(([name,row])=>actual.get(name)?.sha===row.sha&&actual.get(name)?.mode===row.mode&&actual.get(name)?.type===row.type),'Seed commit paths, bytes or executable modes differ');return record;};
 let existing=await api('GET',branchRoute,undefined,{missing:true}),newCommit;
 if(existing){newCommit=existing.object.sha;await compareTree(newCommit);}else{
   for(const row of entries)if(row.data){const blob=await api('POST',base+'/git/blobs',{content:row.data.toString('base64'),encoding:'base64'});requireThat(blob.sha===row.sha,'Uploaded seed blob differs');}
   const createdTree=await api('POST',base+'/git/trees',{base_tree:commit.tree.sha,tree:entries.map(({data,...row})=>row)});requireThat(/^[a-f0-9]{40}$/.test(createdTree.sha),'Seed tree identity missing');
   const created=await api('POST',base+'/git/commits',{message:'Refresh native compiler seeds\n\nGenerated from '+context.sourceCommit+'.\n\nSigned-off-by: github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>',tree:createdTree.sha,parents:[head]});newCommit=created.sha;await compareTree(newCommit);
   requireThat((await api('GET',base+'/git/ref/heads/'+context.baseBranch)).object.sha===head,'Destination moved before PR branch creation; rerun using retained artifacts');
   try{await api('POST',base+'/git/refs',{ref:'refs/heads/'+branch,sha:newCommit});}catch(error){if(![409,422].includes(error.status))throw error;}existing=await api('GET',branchRoute);requireThat(existing.object.sha===newCommit,'Unexpected automation branch; it will not be overwritten');
 }
 const listing=await api('GET',base+'/pulls?state=open&base='+context.baseBranch+'&head='+encodeURIComponent('kelftlang:'+branch)+'&per_page=100');requireThat(Array.isArray(listing)&&listing.length<=1,'Ambiguous seed pull request');let pr=listing[0];
 if(!pr){requireThat((await api('GET',base+'/git/ref/heads/'+context.baseBranch)).object.sha===head,'Destination moved before PR creation');const body='Refresh native compiler seed components. Compiler cores and testing policies are retained.\n\nProducer commit: `'+context.sourceCommit+'`\n\n'+reports.map(report=>'- '+report.target+': report `'+report.id+'`; '+report.files.length+' seed files; '+(linuxTarget(report.target)?(report.evidence.relink?'modified-runtime proof regenerated':'modified-runtime proof reused')+'; ':'')+(report.evidence.boundaryRetained?'boundary retained':'Ubuntu boundary replaced; doctor, granted read and withheld read passed')+'; metadata, policy and Hello World checks passed.\n\n```json\n'+JSON.stringify(report.evidence.componentHashes,null,2)+'\n```').join('\n')+'\n\nAuthenticated artifacts:\n'+transports.map(row=>'- Run '+row.run+', artifact '+row.artifact+', ZIP `'+row.archive.sha256+'`.').join('\n')+'\n\nReview component provenance, inventories and corresponding sources before merging. No release was published; no compiler-core generations were rebuilt.';pr=await api('POST',base+'/pulls',{title:'Refresh native compiler seeds for '+context.baseBranch,head:branch,base:context.baseBranch,body,draft:false});}
 const checkPR=value=>requireThat(Number.isSafeInteger(value.number)&&value.number>0&&value.html_url==='https://github.com/kelftlang/kelft/pull/'+value.number&&value.base?.ref===context.baseBranch&&value.head?.ref===branch&&value.head?.sha===newCommit&&value.state==='open'&&!value.auto_merge,'Created seed PR identity differs');checkPR(pr);pr=await api('GET',base+'/pulls/'+pr.number);checkPR(pr);return {status:'pull-request',url:pr.html_url,number:pr.number,base:context.baseBranch,branch,commit:newCommit};
}
export function verifyDeltaEvidence(directory,target,delta,baseline){
 const prefix='bootstrap/'+target+'/',record=delta.get(prefix+'provenance/refresh.json');
 requireThat(record,'Refreshed seed evidence missing');
 const refresh=JSON.parse(record.data);
 const oldSeed=readJSON(safeFile(directory,prefix+'seed.json'));
 const boundary=delta.get(prefix+'bin/kelft-boundary');
 const expected=adoptCompiler({directory,target,...baseline,coverageBoundary:boundary?sha256(boundary.data):oldSeed.producer.boundarySHA256});
 requireThat(hash(expected)===hash(refresh.adoption),'Seed evidence reuse differs from independent review');
 verifyRefreshObligations(baseline.files,readJSON(path.join(directory,'.publication.json')).files,readJSON(path.join(directory,'release-review.json')).trademarkTransition);
}
export async function seedPullRequest({directory=root,input,targets,env=process.env,fetcher=fetch}={}){
 const context=refreshContext(env),identity=snapshot(directory),updates=new Map(),reports=[],transports=[];requireThat(Array.isArray(targets)&&targets.length>0&&new Set(targets).size===targets.length&&targets.every(target=>TARGETS.includes(target)),'Selected refresh targets required');
 for(const target of targets){const choices=fs.readdirSync(input).map(name=>({name,match:name.match(new RegExp('^seed-refresh-'+target+'-attempt-([1-9][0-9]{0,4})$'))})).filter(row=>row.match&&Number(row.match[1])<=Number(env.GITHUB_RUN_ATTEMPT)&&fs.existsSync(path.join(input,row.name,'refresh.json'))).sort((a,b)=>Number(b.match[1])-Number(a.match[1]));requireThat(choices.length>0,'Successful refresh artifact missing: '+target);const parent=path.join(input,choices[0].name),transport=await authenticateRemoteArtifact({directory:parent,target,runID:Number(env.GITHUB_RUN_ID),token:env.GH_TOKEN,repository:'kelftlang/kelft',workflow:'.github/workflows/release.yml',branch:context.baseBranch,expectedCommit:context.sourceCommit,fetcher,seedRefresh:true}),report=readJSON(safeFile(parent,'refresh.json'));requireThat(report.target===target&&report.sourceCommit===context.sourceCommit&&report.baseBranch===context.baseBranch,'Refresh artifact source differs');const delta=validateUpdate(report,name=>fs.readFileSync(safeFile(parent,'updates/'+name)),directory,identity);if(delta.size){
   const retained=path.join(directory,'bootstrap',target,'provenance/compiler-qualification.json');
   const scratch=fs.mkdtempSync(path.join(os.tmpdir(),'kelft-seed-evidence-'));
   try{
    const baseline=fs.existsSync(retained)?readJSON(retained):await loadBaseline({directory,target,out:path.join(scratch,'baseline'),token:env.GH_TOKEN,fetcher});
    verifyDeltaEvidence(directory,target,delta,baseline);
    const proposed=delta.get('bootstrap/'+target+'/provenance/compiler-qualification.json');
    if(proposed){
     const record=JSON.parse(proposed.data);
     // Readers on Linux, Windows and macOS have independent extractor identities.
     requireThat(/^sha256:[a-f0-9]{64}$/.test(record.transport?.extractor?.sha256??'')&&Number.isSafeInteger(record.transport.extractor.bytes)&&record.transport.extractor.bytes>0,'Missing producer extractor identity');
     const expected={report:baseline.report,files:baseline.files,release:baseline.release,transport:{...baseline.transport,extractor:record.transport.extractor}};
     requireThat(hash(record)===hash(expected),'Submitted historical evidence differs');
    }
   }finally{fs.rmSync(scratch,{force:true,recursive:true});}
  }
  for(const [name,value]of delta){requireThat(!updates.has(name),'Overlapping target updates');updates.set(name,value);}reports.push(report);transports.push(transport);}
 assembleReviewedRefresh(directory,updates,reports);
 return createSeedPR({api:maintenanceClient(env.GH_TOKEN,fetcher),directory,updates,reports,context,transports,assembled:true});
}
if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){const args=options(process.argv.slice(2),['--input','--targets']),result=await seedPullRequest({input:path.resolve(args.input),targets:JSON.parse(args.targets)});console.log(JSON.stringify(result));if(process.env.GITHUB_STEP_SUMMARY)fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,result.url?'Seed refresh PR: '+result.url+'\n':result.reason+'\n');}
