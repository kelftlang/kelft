import {seedDecision} from './seed-policy.mjs';
// Seed updates are bounded deltas against an authenticated publication inventory.
import {boundaryFor,reviewedBoundaryChange} from './seed-ubuntu.mjs';
import fs from 'node:fs';import path from 'node:path';
import {json,sha256,readJSON,requireThat,safeFile,safeName} from './common.mjs';
export const hash=value=>sha256(json(value));
export function obligationInputs(files){return files.filter(row=>/^(?:LICENSE|LICENSES\/|licensing\.json$|TRADEMARKS\.md$)|^bootstrap\/(?:sources\/dependencies\/|[^/]+\/notices\/)|^host\/(?:driver\/Cargo\.lock$|native\/artifact-tools\.lock\.json$)/.test(row.path));}
export function verifyRefreshObligations(baselineFiles,currentFiles,transition){
 const baseline=obligationInputs(baselineFiles),current=obligationInputs(currentFiles);
 const name='TRADEMARKS.md',before=baseline.find(row=>row.path===name);
 const adjusted=baseline.map(row=>row===before?{...row,sha256:transition?.after?.sha256,bytes:transition?.after?.bytes}:row);
 const identity=row=>row?hash([row.sha256,row.bytes]):'';
 if(seedDecision('obligations',hash(baseline),hash(current),hash(adjusted),identity(before),identity(transition?.before),transition?.reason?.trim()?transition.path:'')==='allow')return;
 const prior=new Map(baseline.map(row=>[row.path,row])),next=new Map(current.map(row=>[row.path,row]));
 const changed=[...new Set([...prior.keys(),...next.keys()])].filter(key=>JSON.stringify(prior.get(key))!==JSON.stringify(next.get(key)));
 throw Error('Protected seed inputs require explicit review: '+(changed.join(', ')||'inventory order or duplicate entries'));
}
export function updateInputs(directory,target,identity){const files=readJSON(path.join(directory,'.publication.json')).files;return {target,maintenancePolicy:hash(files.filter(row=>row.path.startsWith('maintenance/')||row.path==='selfhost/toolchain/seed-refresh-policy.kelft'||row.path==='scripts/seed-policy.mjs')),core:identity.components[target].core,host:identity.components[target].host,policies:identity.components[target].policies,releaseSHA256:files.find(row=>row.path==='release.json').sha256,seedSHA256:identity.seeds[target].manifestSHA256,obligations:hash(obligationInputs(files))};}
export function splitUpdate(name,data,mode){
 requireThat(data.length<=256*1024*1024,'Seed member exceeds bound');if(data.length<=48*1024*1024)return {files:new Map([[name,{data,mode}]]),split:null};requireThat(name.startsWith('rootfs/'),'Oversized executable outside split root');const files=new Map(),parts=[];
 for(let at=0;at<data.length;at+=48*1024*1024){const bytes=data.subarray(at,Math.min(data.length,at+48*1024*1024)),file='parts/'+sha256(data).slice(7)+'-'+parts.length;files.set(file,{data:bytes,mode:0o644});parts.push({path:file,bytes:bytes.length,sha256:sha256(bytes)});}return {files,split:{path:name,bytes:data.length,sha256:sha256(data),mode,parts}};
}
export const allowedUpdate=(name,target)=>seedDecision('path',target,name)==='allow';
export function makeUpdate({directory,target,identity,updates,removals=[],evidence,sourceCommit,baseBranch}){
 requireThat(/^[a-f0-9]{40}$/.test(sourceCommit)&&['dev','main'].includes(baseBranch),'Exact public refresh source required');const before=new Map(readJSON(path.join(directory,'.publication.json')).files.map(row=>[row.path,row])),files=[];
 for(const [name,{data,mode}]of updates){safeName(name);requireThat(allowedUpdate(name,target)&&[0o644,0o755].includes(mode),'Unexpected seed update path or mode: '+name);const prior=before.get(name);if(prior?.sha256===sha256(data))continue;files.push({path:name,before:prior?.sha256??null,after:sha256(data),bytes:data.length,mode});}
 for(const name of removals){requireThat(allowedUpdate(name,target)&&before.has(name),'Unexpected seed retirement');files.push({path:name,before:before.get(name).sha256,after:null});}
 files.sort((a,b)=>a.path<b.path?-1:1);requireThat(new Set(files.map(row=>row.path.toLowerCase())).size===files.length&&files.length<=8192,'Duplicate or oversized update set');
 const binary=files.find(row=>row.path==='bootstrap/'+target+'/bin/kelft-boundary');
 const descriptor=files.find(row=>row.path==='bootstrap/'+target+'/supervisor.json');
 if(binary||descriptor||evidence.boundaryRetained===false)requireThat(evidence.boundaryRetained===false&&reviewedBoundaryChange(target,binary?.before,binary?.after,descriptor?.before,descriptor?.after),'Unreviewed Ubuntu boundary pair');
 const value={schema:'kelft.seed-refresh/1',status:'passed',target,sourceCommit,baseBranch,inputs:updateInputs(directory,target,identity),files,evidence,compilerGenerationsRebuilt:false,releaseEligible:false};return {...value,id:hash(value)};
}
export function validateUpdate(report,read,directory,identity){
 const ubuntuBoundary=boundaryFor(report.target);
 const {id,...value}=report;requireThat(report.schema==='kelft.seed-refresh/1'&&report.status==='passed'&&id===hash(value),'Refresh report differs');requireThat(JSON.stringify(report.inputs)===JSON.stringify(updateInputs(directory,report.target,identity)),'Relevant source or seed drift; refresh inputs changed');
 requireThat(report.compilerGenerationsRebuilt===false&&report.evidence?.compilerRetained===true&&(report.evidence?.boundaryRetained===true||ubuntuBoundary&&report.evidence?.boundaryRetained===false&&report.evidence?.ubuntuBoundary?.doctor===true&&report.evidence.ubuntuBoundary.grantedRead===true&&report.evidence.ubuntuBoundary.withheldRead==='KRT_CAPABILITY')&&report.evidence?.testingPolicyRetained===true&&report.evidence?.metadata?.status==='passed'&&report.evidence?.policy?.status==='passed'&&report.evidence?.hello===true,'Incomplete focused refresh evidence');
 const before=new Map(readJSON(path.join(directory,'.publication.json')).files.map(row=>[row.path,row])),seen=new Set();requireThat(Array.isArray(report.files)&&report.files.length<=8192,'Refresh file bound');
 const updates=new Map();for(const row of report.files){safeName(row.path);requireThat(allowedUpdate(row.path,report.target)&&!seen.has(row.path.toLowerCase()),'Unexpected or duplicate seed update');seen.add(row.path.toLowerCase());requireThat((before.get(row.path)?.sha256??null)===row.before,'Modified seed destination: '+row.path);if(row.before!==null)requireThat(sha256(fs.readFileSync(safeFile(directory,row.path)))===row.before,'Modified seed destination bytes: '+row.path);else requireThat(!fs.existsSync(safeFile(directory,row.path)),'Unexpected seed destination: '+row.path);if(row.after===null){updates.set(row.path,null);continue;}const bytes=read(row.path);requireThat(bytes.length===row.bytes&&sha256(bytes)===row.after&&[0o644,0o755].includes(row.mode),'Seed artifact bytes or mode differ: '+row.path);updates.set(row.path,{data:bytes,mode:row.mode});}
 const prefix='bootstrap/'+report.target+'/',seedData=updates.get(prefix+'seed.json');if(!seedData){requireThat(report.evidence.boundaryRetained && updates.size===0,'Missing updated seed manifest');return updates;}
 const seed=JSON.parse(seedData.data),previous=readJSON(safeFile(directory,prefix+'seed.json')),suffix=report.target.startsWith('windows')?'.exe':'',oldRows=new Map(previous.files.map(row=>[row.path,row]));
 requireThat(seed.schema==='kelft.native-seed/1'&&seed.target===report.target&&seed.releaseEligible===false,'Invalid updated seed contract');
 const transitioning=report.evidence.boundaryRetained===false;
 if(transitioning){
  const observed=name=>{
   const change=updates.get(prefix+name);
   return [oldRows.get(name)?.sha256??'',change?sha256(change.data):''];
  };
  requireThat(reviewedBoundaryChange(report.target,...observed('bin/kelft-boundary'),...observed('supervisor.json')),'Unreviewed Ubuntu boundary pair');
  const producer=seed.componentProducers?.boundary;
  requireThat(producer?.sourceCommit===report.sourceCommit && producer.sha256===report.evidence.componentHashes?.boundary &&
   producer.sha256===ubuntuBoundary.files['bin/kelft-boundary'].after && producer.supervisorSHA256===ubuntuBoundary.files['supervisor.json'].after,
   'Ubuntu boundary producer differs');
 }
 for(const name of ['bin/kelft-boundary','supervisor.json']){
  const change=updates.get(prefix+name);
  if(transitioning){requireThat(change&&change.mode===oldRows.get(name).mode,'Unreviewed Ubuntu boundary change: '+name);}
  else requireThat(!updates.has(prefix+name),'Retained Ubuntu boundary changed: '+name);
 }
 for(const name of ['rootfs/compiler'+suffix,...(transitioning?[]:['bin/kelft-boundary'+suffix]),'rootfs/policies/testing'+suffix]){const row=seed.files.find(row=>row.path===name);requireThat(JSON.stringify(row)===JSON.stringify(oldRows.get(name)),'Retained seed component changed: '+name);}
 requireThat(Array.isArray(seed.files)&&seed.files.length<=8192&&new Set(seed.files.map(row=>row.path.toLowerCase())).size===seed.files.length&&previous.files.every(row=>seed.files.some(next=>next.path===row.path)),'Seed inventory paths differ');
 const overlay=name=>{const full=prefix+name;requireThat(!updates.has(full)||updates.get(full)!==null,'Missing refreshed seed payload: '+name);return updates.get(full)?.data??fs.readFileSync(safeFile(directory,full));},partsPath=prefix+'seed-parts.json',parts=updates.has(partsPath)?JSON.parse(updates.get(partsPath).data):fs.existsSync(safeFile(directory,partsPath))?readJSON(safeFile(directory,partsPath)):{schema:'kelft.seed-parts/1',files:[]};
 requireThat(parts.schema==='kelft.seed-parts/1'&&Array.isArray(parts.files)&&parts.files.length<=8192,'Invalid refreshed split manifest');const virtual=new Map(),physical=new Set();
 for(const spec of parts.files){safeName(spec.path);requireThat(spec.path.startsWith('rootfs/')&&!virtual.has(spec.path)&&Array.isArray(spec.parts)&&spec.parts.length>0&&spec.parts.length<=256,'Invalid refreshed split destination');virtual.set(spec.path,spec);for(const part of spec.parts){safeName(part.path);requireThat(part.path.startsWith('parts/')&&!physical.has(part.path),'Duplicate refreshed seed part');physical.add(part.path);}}
 const priorParts=fs.existsSync(safeFile(directory,partsPath))?readJSON(safeFile(directory,partsPath)).files:[],accounted=new Set([prefix+'seed.json',partsPath,'bootstrap/sources/'+report.target+'.tar.gz']);for(const name of physical)requireThat(!updates.has(prefix+name)||updates.get(prefix+name)!==null,'Retired seed part is still required');
 for(const row of seed.files){safeName(row.path);requireThat([0o644,0o755].includes(row.mode),'Invalid refreshed seed mode');const full=prefix+row.path,change=updates.get(full),prior=oldRows.get(row.path);accounted.add(full);
   if(virtual.has(row.path)){
     const spec=virtual.get(row.path);requireThat(!change&&(updates.has(full)||!fs.existsSync(safeFile(directory,full))),'Physical split destination present');requireThat(spec.bytes===row.bytes&&spec.sha256===row.sha256&&spec.mode===row.mode,'Split seed inventory differs');if(row.path!=='rootfs/policies/rebuild'+suffix)requireThat(JSON.stringify(spec)===JSON.stringify(priorParts.find(item=>item.path===row.path)),'Retained split payload changed');
     if(JSON.stringify(prior)!==JSON.stringify(row)||spec.parts.some(part=>updates.has(prefix+part.path))){let total=0;const chunks=[];for(const part of spec.parts){requireThat(Number.isSafeInteger(part.bytes)&&part.bytes>0&&part.bytes<=48*1024*1024,'Refreshed part bound');total+=part.bytes;requireThat(total<=256*1024*1024,'Refreshed split payload bound');const bytes=overlay(part.path);requireThat(bytes.length===part.bytes&&sha256(bytes)===part.sha256,'Refreshed seed part differs');chunks.push(bytes);}requireThat(total===row.bytes&&sha256(Buffer.concat(chunks,total))===row.sha256,'Refreshed split bytes differ');}
     for(const part of spec.parts)accounted.add(prefix+part.path);
   }else if(change)requireThat(sha256(change.data)===row.sha256&&change.data.length===row.bytes&&change.mode===row.mode,'Seed inventory differs: '+row.path);else requireThat(JSON.stringify(prior)===JSON.stringify(row)&&!updates.has(full),'Unaccounted seed payload: '+row.path);
 }
 for(const [name,item]of updates)requireThat(accounted.has(name)||item===null&&name.startsWith(prefix+'parts/'),'Uninventoried seed update: '+name);
 const coordinator=seed.files.find(row=>row.path==='bin/kelft'+suffix);requireThat(seed.producer.compilerSHA256===previous.producer.compilerSHA256&&seed.producer.boundarySHA256===(transitioning?ubuntuBoundary.files['bin/kelft-boundary'].after:previous.producer.boundarySHA256)&&seed.producer.coordinatorSHA256===coordinator.sha256,'Retained producer or coordinator identity changed');
 const source=updates.get('bootstrap/sources/'+report.target+'.tar.gz');if(source)requireThat(seed.sources.file==='../sources/'+report.target+'.tar.gz'&&seed.sources.sha256===sha256(source.data),'Corresponding source inventory differs');return updates;
}
export function deriveFiles(directory,updates,reports,metadata={}){
 const publication=metadata.publication??readJSON(path.join(directory,'.publication.json')),assets=metadata.assets??readJSON(path.join(directory,'bootstrap/assets.json')),allowlist=metadata.allowlist??readJSON(path.join(directory,'publication.json')),review=metadata.review??readJSON(path.join(directory,'release-review.json')),rows=new Map(publication.files.map(row=>[row.path,row])),assetRows=new Map(assets.files.map(row=>[row.path,row]));
 const put=(name,value)=>updates.set(name,{data:json(value),mode:0o644});
 for(const [name,item]of updates){requireThat(name.startsWith('bootstrap/'),'Only bootstrap deltas may precede derived files');if(item){rows.set(name,{path:name,bytes:item.data.length,sha256:sha256(item.data)});assetRows.set(name.slice(10),{path:name.slice(10),bytes:item.data.length,sha256:sha256(item.data),mode:item.mode});}else{rows.delete(name);assetRows.delete(name.slice(10));}}
 const index=metadata.seedIndex??readJSON(path.join(directory,'bootstrap/seeds.json'));index.version=readJSON(path.join(directory,'release.json')).version;for(const host of index.hosts){const report=reports.find(row=>row.target===host.target);if(report)host.componentRefresh={sourceCommit:report.sourceCommit,reportSHA256:hash(report)};}put('bootstrap/seeds.json',index);assetRows.set('seeds.json',{path:'seeds.json',bytes:json(index).length,sha256:sha256(json(index)),mode:0o644});
 // assets.json inventories bootstrap payloads, not itself or the bootstrap guide.
 assetRows.delete('assets.json');assetRows.delete('README.md');put('bootstrap/assets.json',{...assets,files:[...assetRows.values()].sort((a,b)=>a.path<b.path?-1:1)});
 const existing=new Map(allowlist.files.map(row=>[row.path,row]));for(const [name,item]of updates){if(item&&!existing.has(name))existing.set(name,{source:'tools/compiler-release/'+name,path:name});if(!item)existing.delete(name);}
 allowlist.files=[...existing.values()].sort((a,b)=>a.path<b.path?-1:1);allowlist.retiredFiles=[...new Set([...(allowlist.retiredFiles??[]),...[...updates].filter(([,value])=>value===null).map(([name])=>name)])].filter(name=>!existing.has(name));put('publication.json',allowlist);
 const priorReview=hash(review);for(const subject of review.subjects){if(updates.has(subject.path)){const item=updates.get(subject.path);requireThat(item,'Reviewed input retired; explicit dependency review required: '+subject.path);subject.sha256=sha256(item.data);subject.carriedForwardFrom=priorReview;subject.basis+='; reviewed bootstrap delta with per-component producer and dependency identities';}}
 review.seedRefresh={schema:'kelft.seed-review-carry-forward/1',priorReviewSHA256:priorReview,obligationsSHA256:hash(obligationInputs(publication.files)),reports:reports.map(row=>({target:row.target,id:row.id,sourceCommit:row.sourceCommit}))};put('release-review.json',review);
 for(const [name,item]of updates){if(item)rows.set(name,{path:name,bytes:item.data.length,sha256:sha256(item.data)});else rows.delete(name);}
 const producers=new Map((publication.generatedSeeds??[]).map(row=>[row.target,row]));
 for(const row of reports)producers.set(row.target,{target:row.target,sourceCommit:row.sourceCommit,reportSHA256:hash(row)});
 put('.publication.json',{...publication,sourceDirty:true,generatedSeeds:[...producers.values()],files:[...rows.values()].sort((a,b)=>a.path<b.path?-1:1)});return updates;
}
