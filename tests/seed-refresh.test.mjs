import {spawnSync} from 'node:child_process';
import {checkMacRefreshHost} from '../scripts/release-actions.mjs';
import {runSeedRequest,createPolicyWorkDirectory,hostInputDifferences} from '../scripts/seed-policy.mjs';
import {safeFile} from '../scripts/common.mjs';
import {fileURLToPath} from 'node:url';
import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import path from 'node:path';import os from 'node:os';import zlib from 'node:zlib';import {createHash} from 'node:crypto';
import {boundaryFor,reviewedBoundaryChange,probeBoundary} from '../scripts/seed-ubuntu.mjs';
import {staticRuntimeInputs} from '../scripts/seed-linux.mjs';
import {currentProof,retainedProof,procedureIdentity,proofPath,withSeedOverlay} from '../scripts/seed-relink.mjs';
import {json,sha256,inventory} from '../scripts/common.mjs';import {refreshBuildPlan,refreshContext,sourceBundle,policyProbes,metadataChecks} from '../scripts/seed-refresh.mjs';import {makeUpdate,validateUpdate,deriveFiles,hash,splitUpdate,verifyRefreshObligations} from '../scripts/seed-update.mjs';import {assembleReviewedRefresh,verifyDeltaEvidence,createSeedPR,maintenanceClient,seedOnlyPaths} from '../scripts/seed-pull-request.mjs';import {tarGzip,readTar,zip} from '../scripts/archive.mjs';import {inputClosure} from '../scripts/release-identities.mjs';import {BASELINE,adoptCompiler} from '../scripts/release-baseline.mjs';import {authenticateRemoteArtifact} from '../scripts/release-artifact.mjs';import {TARGETS,validateQualification} from '../scripts/release-contracts.mjs';
const oid=bytes=>createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex'),h=sha256('fixture'),candidate='a'.repeat(40),target='linux-x86_64';
function relinkFixture(directory,target){
 const source='release-evidence/'+target+'-strlen.c',manifest='bootstrap/'+target+'/seed.json';
 const receipt='bootstrap/'+target+'/provenance/refresh.json';
 const archives=['libc.a','libgcc.a','libgcc_eh.a'].map(name=>({path:'/usr/lib/'+name,sha256:sha256(name)}));
 put(directory,manifest,'seed');put(directory,receipt,{host:{staticRuntimeInputs:archives}});
 put(directory,source,'controlled source');
 put(directory,'bootstrap/sources/dependencies/'+target+'/index.json',{packages:[{source:'glibc',archives:[{path:'glibc.orig.tar.xz',sha256:h}]}]});
 for(const name of ['scripts/test-refreshed-linux-relink.mjs','scripts/build-ubuntu-boundary.py','scripts/seed.mjs','scripts/seed-payload.mjs',
  'scripts/release-generation.mjs','host/scripts/build-native-installed-host.mjs','host/scripts/direct-toolchain.mjs']) put(directory,name,name);
 const proof={schema:'kelft.modified-runtime-relink/1',target,status:'passed',emptyRuntimePATH:true,releaseEligible:false,
  modifiedRuntimeSource:true,modifiedHostExecution:true,originalHostsUnchanged:true,modifiedSourceSHA256:sha256('controlled source'),
  sourceArchiveSHA256:h,modifiedObjectSHA256:h,modifiedLibcSHA256:h,modifiedHostSHA256:h,modifiedBoundarySHA256:h,hostBuildScriptSHA256:h,
  seedManifestSHA256:sha256('seed'),refreshSHA256:sha256(fs.readFileSync(path.join(directory,receipt))),
  originalRuntimeInputs:archives.map(row=>({name:path.basename(row.path),sha256:row.sha256}))};
 const review={target,status:'passed',evidence:proofPath(target),modifiedSource:source,modifiedSourceSHA256:proof.modifiedSourceSHA256,
  evidenceSHA256:sha256(json(proof)),procedureSHA256:procedureIdentity(directory)};
 put(directory,review.evidence,proof);return {proof,review,manifest};
}
test('Linux relink reuse binds the final seed, procedure, runtime archives and execution result', t=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'kelft-relink-test-'));
 t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
 const {proof,review,manifest}=relinkFixture(directory,target);put(directory,'release-review.json',{relink:[review]});
 put(directory,'.publication.json',{files:inventory(directory)});
 assert.equal(retainedProof(directory,target),true);
 for(const change of [{target:'linux-arm64'},{modifiedHostExecution:false},{seedManifestSHA256:h},{refreshSHA256:h},
  {originalRuntimeInputs:proof.originalRuntimeInputs.map(row=>({...row,sha256:h}))}])
  assert.equal(currentProof(directory,target,review,{...proof,...change}),false);
 assert.equal(currentProof(directory,target,{...review,procedureSHA256:h},proof),false);
 withSeedOverlay(directory,new Map([[manifest,{data:Buffer.from('next seed'),mode:0o644}]]),view=>{
  assert.equal(retainedProof(view,target),false);
  assert.equal(currentProof(view,target,review,{...proof,seedManifestSHA256:sha256('next seed')}),true);
 });
 assert.equal(retainedProof(directory,target),true);
 put(directory,review.evidence,{...proof,target:'linux-arm64'});
 assert.throws(()=>retainedProof(directory,target),/evidence changed/);
});
test('collector reviews both evidence-only changes together and rejects incomplete assembly',t=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'kelft-collector-test-'));
 t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
 const fixtures=['linux-arm64','linux-x86_64'].map(target=>relinkFixture(directory,target));
 const subjects=['host/driver/Cargo.lock','host/native/artifact-tools.lock.json','bootstrap/assets.json'].map(name=>{
  put(directory,name,{files:[]});return {path:name,sha256:sha256(json({files:[]})),decision:'satisfied',basis:'fixture'};
 });
 put(directory,'release-review.json',{schema:'kelft.release-review/1',subjects,
  components:Array.from({length:44},()=>({decision:'satisfied'})),
  relink:fixtures.map(({review})=>({...review,procedureSHA256:h}))});
 put(directory,'.publication.json',{files:inventory(directory)});
 const reports=fixtures.map(({proof,review})=>({target:proof.target,files:[],evidence:{relink:{proof,procedureSHA256:review.procedureSHA256}}}));
 assert.throws(()=>assembleReviewedRefresh(directory,new Map(),reports.slice(0,1)),/linux-x86_64.*procedure/);
 const swapped=structuredClone(reports);swapped[0].evidence=reports[1].evidence;
 assert.throws(()=>assembleReviewedRefresh(directory,new Map(),swapped),/target or review destination/);
 const result=assembleReviewedRefresh(directory,new Map(),reports);
 assert.deepEqual([...result.keys()].sort(),['.publication.json','release-review.json',...reports.map(r=>proofPath(r.target))].sort());
 withSeedOverlay(directory,result,view=>{
  assert.ok(reports.every(r=>retainedProof(view,r.target)));
  assert.equal(assembleReviewedRefresh(view,new Map(),[]).size,0);
 });
});
test('refresh admits only the reviewed trademark transition',()=>{
 const mark={path:'TRADEMARKS.md',bytes:3,sha256:sha256('old')},license={path:'LICENSE',bytes:4,sha256:sha256('same')};
 const changed={...mark,sha256:sha256('new')},before=[license,mark],after=[license,changed];
 const review={path:mark.path,before:mark,after:changed,reason:'Reviewed tagline update'};
 verifyRefreshObligations(before,before);
 verifyRefreshObligations(before,after,review);
 for(const [files,record] of [[after,undefined],[after,{...review,path:'LICENSE'}],[after,{...review,before:changed}],
  [[license,{...changed,sha256:sha256('yet another tagline')}],review],[[license,{...changed,bytes:4}],review],
  [[{...license,sha256:sha256('edit')},changed],review],[[changed],review],[[...after,{...license,path:'LICENSES/new'}],review]]){
  assert.throws(()=>verifyRefreshObligations(before,files,record),/explicit review/);
 }
});
function scratch(t){const root=fs.mkdtempSync(path.join(os.tmpdir(),'kelft seed PR Î© '));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));return root;}
test('policy bootstrap resolves the scratch parent and rejects symlinks inside the work directory',t=>{
 const directory=scratch(t),alias=path.join(directory,'alias'),physical=path.join(directory,'physical');
 fs.mkdirSync(physical);
 fs.symlinkSync(physical,alias,'junction');
 const work=createPolicyWorkDirectory(alias);
 assert.equal(work,fs.realpathSync.native(work));
 fs.symlinkSync(physical,path.join(work,'inner'),'junction');
 assert.throws(()=>safeFile(work,'inner/source'),/Symlink input/);
});
test('snapshot diagnostic identifies changed, same-size and missing host files',t=>{
 const file=path.join(scratch(t),'input');
 fs.writeFileSync(file,'old');
 const input={path:file,size:3,sha256:sha256('old'),mode:fs.statSync(file).mode&0o7777};
 assert.deepEqual(hostInputDifferences([input]),[]);
 fs.writeFileSync(file,'new');
 const [difference]=hostInputDifferences([input]);
 assert.ok([file,input.sha256,sha256('new')].every(value=>difference.includes(value)));
 fs.unlinkSync(file);
 assert.deepEqual(hostInputDifferences([input]),[file+': ENOENT']);
});
function put(root,name,data){const file=path.join(root,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,Buffer.isBuffer(data)||typeof data==='string'?data:json(data));}
function fixture(t,target='linux-x86_64'){const directory=scratch(t),seed={schema:'kelft.native-seed/1',target,producer:{compilerSHA256:sha256('compiler'),coordinatorSHA256:sha256('host'),boundarySHA256:sha256('boundary')},files:[{path:'rootfs/compiler',bytes:8,sha256:sha256('compiler'),mode:493},{path:'rootfs/policies/testing',bytes:7,sha256:sha256('testing'),mode:493},{path:'bin/kelft',bytes:4,sha256:sha256('host'),mode:493},{path:'bin/kelft-boundary',bytes:8,sha256:sha256('boundary'),mode:493}],releaseEligible:false};
 put(directory,'release.json',{version:'0.1.0-alpha.2',coreVersion:'0.1',intentVersion:'0.2',targets:{[target]:{entry:'selfhost/core.kelft',baseline:'native'}}});put(directory,'selfhost/core.kelft','im'+'port "../stdlib/shared.kelft" as shared;\nfn main()->void {}\n');put(directory,'stdlib/shared.kelft','pub fn hello()->void {}\n');put(directory,'selfhost/toolchain/rebuild.kelft','fn main()->void {}\n');put(directory,'selfhost/toolchain/testing.kelft','fn main()->void {}\n');put(directory,'tests/kelft/a.test.kelft','fn main()->void {}\n');put(directory,'host/driver/src/installed_cli.rs','metadata implementation');put(directory,'README.md','unrelated documentation');put(directory,'LICENSE','existing license');put(directory,'bootstrap/'+target+'/seed.json',seed);
 for(const row of seed.files)put(directory,'bootstrap/'+target+'/'+row.path,row.path.includes('compiler')?'compiler':row.path.includes('testing')?'testing':row.path.includes('boundary')?'boundary':'host');
 put(directory,'bootstrap/seeds.json',{version:'0.1.0-alpha.1',hosts:[{target,releaseEligible:false}],releaseEligible:false});put(directory,'bootstrap/assets.json',{schema:'kelft.seed-assets/1',files:inventory(path.join(directory,'bootstrap')).map(row=>({...row,mode:row.path.includes('bin/')?493:420}))});put(directory,'publication.json',{files:inventory(directory).map(row=>({path:row.path,source:'tools/compiler-release/'+row.path}))});put(directory,'release-review.json',{schema:'kelft.release-review/1',components:[{decision:'satisfied'}],relink:[{status:'passed'}],subjects:[{path:'bootstrap/'+target+'/seed.json',sha256:sha256(json(seed)),decision:'satisfied',basis:'unchanged dependencies'},{path:'bootstrap/assets.json',sha256:sha256(fs.readFileSync(path.join(directory,'bootstrap/assets.json'))),decision:'satisfied',basis:'reviewed dependencies'}]});put(directory,'.publication.json',{schema:'kelft.public-export/1',files:inventory(directory)});
 const identity={version:'0.1.0-alpha.2',components:{[target]:{core:h,host:h,policies:{rebuild:h,testing:h}}},seeds:{[target]:{manifestSHA256:sha256(json(seed))}}},evidence={compilerRetained:true,boundaryRetained:true,testingPolicyRetained:true,metadata:{status:'passed'},policy:{status:'passed'},hello:true,componentHashes:{compiler:seed.producer.compilerSHA256}},context={sourceCommit:candidate,baseBranch:'dev'};
 return {directory,seed,identity,evidence,context};}
function delta(f){const name='bootstrap/'+target+'/bin/kelft',seed=structuredClone(f.seed);seed.files.find(row=>row.path==='bin/kelft').sha256=sha256('new host');seed.files.find(row=>row.path==='bin/kelft').bytes=8;seed.producer.coordinatorSHA256=sha256('new host');return new Map([[name,{data:Buffer.from('new host'),mode:493}],['bootstrap/'+target+'/seed.json',{data:json(seed),mode:420}]]);}
function apiFixture(f,{branch='dev',unsigned=false,tamperedMode=false,prFailure=false,baseDrift=false}={}){
 const blobs=new Map(),baseFiles=new Map(inventory(f.directory).map(row=>{const data=fs.readFileSync(path.join(f.directory,row.path)),sha=oid(data);blobs.set(sha,data);return [row.path,{path:row.path,type:'blob',mode:row.path.includes('/bin/')?'100755':'100644',sha}];})),trees=new Map([['b'.repeat(40),baseFiles]]),head='d'.repeat(40),commits=new Map([[head,{sha:head,tree:{sha:'b'.repeat(40)},parents:[],verification:{verified:true,reason:'valid'}}]]),refs=new Map([['refs/heads/'+branch,head]]),calls=[],prs=[];let n=1;
 if(baseDrift){const name='host/driver/src/installed_cli.rs';baseFiles.get(name).sha=oid(Buffer.from('changed implementation'));}
 const api=async(method,url,body,options={})=>{calls.push({method,url,body});const route=url.replace('/repos/kelftlang/kelft','');if(method==='GET'){
 if(route.startsWith('/git/ref/')){const name='refs/'+route.slice('/git/ref/'.length),sha=refs.get(name);if(!sha){assert.equal(options.missing,true);return null;}return {ref:name,object:{sha}};}
 if(route.startsWith('/git/commits/'))return commits.get(route.split('/').at(-1));if(route.startsWith('/git/trees/')){const treeID=route.split('/').at(-1).split('?')[0],tree=trees.get(treeID);return {truncated:false,tree:[...tree.values()].map(row=>({...row,...(tamperedMode&&treeID!=='b'.repeat(40)&&row.path==='bootstrap/'+target+'/bin/kelft'?{mode:'100644'}:{})}))};}
 if(route.startsWith('/contents/')){const name=route.slice(10).split('?')[0];return {encoding:'base64',content:blobs.get(baseFiles.get(name).sha).toString('base64')};}if(route.startsWith('/pulls?'))return prs;if(/^\/pulls\/[0-9]+$/.test(route))return prs.find(row=>row.number===Number(route.split('/').at(-1)));
 }else if(method==='POST'){
 if(route==='/git/blobs'){const bytes=Buffer.from(body.content,'base64'),sha=oid(bytes);blobs.set(sha,bytes);return {sha};}
 if(route==='/git/trees'){const tree=new Map(trees.get(body.base_tree));for(const row of body.tree){if(row.sha===null)tree.delete(row.path);else tree.set(row.path,row);}const sha=(n++).toString(16).padStart(40,'0');trees.set(sha,tree);return {sha};}
 if(route==='/git/commits'){assert.equal(body.author,undefined);assert.equal(body.committer,undefined);assert.equal(body.signature,undefined);const sha=(n++).toString(16).padStart(40,'0'),commit={sha,tree:{sha:body.tree},parents:body.parents.map(sha=>({sha})),verification:{verified:!unsigned,reason:unsigned?'unsigned':'valid'}};commits.set(sha,commit);return commit;}
 if(route==='/git/refs'){assert.ok(body.ref.startsWith('refs/heads/automation/refresh-seeds/'+branch+'/'));refs.set(body.ref,body.sha);return {ref:body.ref,object:{sha:body.sha}};}
 if(route==='/pulls'){if(prFailure)throw Error('PR creation denied');const pr={number:1,html_url:'https://github.com/kelftlang/kelft/pull/1',state:'open',base:{ref:body.base},head:{ref:body.head,sha:refs.get('refs/heads/'+body.head)},auto_merge:null};prs.push(pr);return pr;}}
 throw Error('Unexpected fake API call: '+method+' '+route);};return {api,calls,prs,refs,baseFiles,blobs,head};
}
test('refresh requires manual public dev/main dispatch and seed-only PR paths',()=>{for(const name of ['dev','main'])assert.equal(refreshContext({GITHUB_REPOSITORY:'kelftlang/kelft',GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_REF:'refs/heads/'+name,GITHUB_SHA:candidate}).baseBranch,name);for(const patch of [{GITHUB_REPOSITORY:'fork/kelft'},{GITHUB_EVENT_NAME:'pull_request'},{GITHUB_REF:'refs/heads/topic'},{GITHUB_REF:'refs/tags/v1'}])assert.throws(()=>refreshContext({GITHUB_REPOSITORY:'kelftlang/kelft',GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_REF:'refs/heads/dev',GITHUB_SHA:candidate,...patch}));assert.equal(seedOnlyPaths(['bootstrap/'+target+'/bin/kelft','.publication.json']),true);for(const name of ['scripts/release.mjs','README.md','bootstrap/'+target+'/rootfs/compiler'])assert.equal(seedOnlyPaths([name]),false);});
test('seed deltas authenticate bytes, modes, destinations and unchanged components',t=>{const f=fixture(t),updates=delta(f),report=makeUpdate({...f,target,updates,...f.context});assert.equal(validateUpdate(report,name=>updates.get(name).data,f.directory,f.identity).size,2);assert.throws(()=>validateUpdate(report,()=>Buffer.from('tampered'),f.directory,f.identity),/bytes/);const edited=structuredClone(f.identity);edited.components[target].host=sha256('new host sources');assert.throws(()=>validateUpdate(report,name=>updates.get(name).data,f.directory,edited),/drift/);assert.throws(()=>makeUpdate({...f,target,updates:new Map([['README.md',{data:Buffer.from('unwanted'),mode:420}]]),...f.context}),/Unexpected/);});
test('derived inventories retain unrelated records and carry only unchanged obligations',t=>{const f=fixture(t),updates=delta(f),report=makeUpdate({...f,target,updates,...f.context});deriveFiles(f.directory,updates,[report]);assert.equal(JSON.parse(updates.get('release-review.json').data).subjects[0].sha256,sha256(updates.get('bootstrap/'+target+'/seed.json').data));const publication=JSON.parse(updates.get('.publication.json').data);assert.equal(publication.files.find(row=>row.path==='README.md').sha256,sha256('unrelated documentation'));assert.equal(publication.files.some(row=>row.path==='.publication.json'),false);});
for(const branch of ['dev','main'])test('bot PR targets '+branch+', preserves modes and reruns without duplicate commits',async t=>{const f=fixture(t),state=apiFixture(f,{branch}),context={...f.context,baseBranch:branch},report=makeUpdate({...f,target,updates:delta(f),...context});const args={api:state.api,directory:f.directory,context,reports:[report],updates:delta(f)};const first=await createSeedPR(args);assert.equal(first.base,branch);assert.equal(state.prs.length,1);const count=state.calls.filter(row=>row.method==='POST'&&row.url.endsWith('/git/commits')).length;await createSeedPR({...args,updates:delta(f)});assert.equal(state.prs.length,1);assert.equal(state.calls.filter(row=>row.method==='POST'&&row.url.endsWith('/git/commits')).length,count);assert.equal(state.refs.get('refs/heads/'+branch),state.head);assert.equal(state.calls.some(row=>row.method==='PATCH'||row.method==='DELETE'),false);});
test('unsigned commits, wrong modes, source drift and denied PR creation stop safely',async t=>{for(const options of [{unsigned:true},{tamperedMode:true},{baseDrift:true},{prFailure:true}]){const f=fixture(t),state=apiFixture(f,options),report=makeUpdate({...f,target,updates:delta(f),...f.context});await assert.rejects(createSeedPR({api:state.api,directory:f.directory,updates:delta(f),reports:[report],context:f.context}));assert.equal(state.refs.get('refs/heads/dev'),state.head);assert.equal(state.calls.some(row=>row.method==='PATCH'||row.method==='DELETE'),false);}});
test('no-op refresh performs no API writes or reads',async()=>{const result=await createSeedPR({api:()=>assert.fail('No API for empty delta'),updates:new Map(),context:{sourceCommit:candidate,baseBranch:'main'}});assert.equal(result.status,'no-op');});
test('maintenance API is confined and reports repository permission failures',async()=>{await assert.rejects(maintenanceClient('token',async()=>new Response('{}',{status:403}))('POST','/repos/kelftlang/kelft/pulls',{}),/403/);await assert.rejects(maintenanceClient('token')('POST','/repos/other/repository/pulls',{}),/audience/);});
test('corresponding-source reader rejects damaged headers, traversal and truncation',()=>{const tar=tarGzip([{path:'selfhost/a.kelft',data:Buffer.from('source')}]),bytes=zlib.gunzipSync(tar);assert.equal(readTar(bytes)[0].data.toString(),'source');const broken=Buffer.from(bytes);broken[0]^=1;assert.throws(()=>readTar(broken),/checksum/);assert.throws(()=>readTar(bytes.subarray(0,600)),/size|Truncated/);assert.throws(()=>tarGzip([{path:'../escape',data:Buffer.from('x')}]));});
test('split payloads retain exact bytes and explicit bounds',()=>{const data=Buffer.alloc(49*1024*1024,65),split=splitUpdate('rootfs/policies/rebuild',data,493);assert.equal(split.split.parts.length,2);assert.equal(sha256(Buffer.concat([...split.files.values()].map(row=>row.data))),sha256(data));assert.throws(()=>splitUpdate('bin/kelft',data,493),/outside split root/);});
test('component closure excludes unrelated policies and rejects missing or changed imports',t=>{const f=fixture(t),files=readJSONFixture(f.directory,'.publication.json').files,before=inputClosure(f.directory,'selfhost/core.kelft',files);assert.equal(before.length,2);put(f.directory,'selfhost/toolchain/rebuild.kelft','changed policy');assert.deepEqual(inputClosure(f.directory,'selfhost/core.kelft',files),before);put(f.directory,'stdlib/shared.kelft','changed compiler dependency');assert.throws(()=>inputClosure(f.directory,'selfhost/core.kelft',files),/changed/);});
function readJSONFixture(root,name){return JSON.parse(fs.readFileSync(path.join(root,name)));}
test('native static runtime review is carried only for identical actual archives',t=>{const directory=scratch(t),rows=['libc.a','libgcc.a','libgcc_eh.a'].map(name=>({path:'/sdk/'+name,role:'static native runtime',sha256:sha256(name)}));put(directory,'bootstrap/sources/dependencies/'+target+'/index.json',{files:rows});const inspect=file=>({bytes:1,sha256:sha256(path.posix.basename(file))});assert.equal(staticRuntimeInputs(directory,target,inspect).length,3);assert.equal(staticRuntimeInputs(directory,target,inspect,file=>'/selected/'+path.posix.basename(file))[0].selectedPath,'/selected/libc.a');assert.throws(()=>staticRuntimeInputs(directory,target,inspect,()=>'/selected/different-libc.a'),/explicit dependency\/source review/);assert.throws(()=>staticRuntimeInputs(directory,target,()=>({bytes:1,sha256:h})),/explicit dependency\/source review/);});

function historical(f){
 const files=readJSONFixture(f.directory,'.publication.json').files,compiler={bytes:8,sha256:sha256('compiler')},artifact={bytes:7,sha256:sha256('testing')},hosts={coordinator:h,boundary:f.seed.producer.boundarySHA256},policies={rebuild:artifact,testing:artifact},snapshot={id:BASELINE.snapshot,publicCommit:BASELINE.commit,version:'0.1.0-alpha.1',sourceInventorySHA256:sha256(JSON.stringify(files)),compilerSourcesSHA256:h,seeds:{[target]:{manifestSHA256:h,compilerSHA256:compiler.sha256,hosts}}},report={schema:'kelft.release-qualification/1',target,status:'passed',snapshot,seedManifestSHA256:h,generations:[{name:'S1',compiler,hosts},...['S2','S3'].map(name=>({name,compiler,object:artifact,policies,hosts,sourceInventorySHA256:h,producerCompilerSHA256:compiler.sha256,independentSourceCopy:name==='S3'}))],coverage:{tests:{failed:0,passed:38,cases:Array.from({length:38},(_,i)=>'test-'+i)},corpus:{failed:0,passed:53,cases:Array.from({length:53},(_,i)=>'case-'+i)}},emptyRuntimePATH:true,reproduciblePackage:true,extracted:{status:'passed',checks:['cli','hello','diagnostics','unicode-paths','source-edit','tampered-runtime','confinement','resource-limit','descendant-cleanup'].map(name=>({name,status:'passed'}))},artifact:{file:'old.tar.gz',...artifact}};
 return {report,files,release:readJSONFixture(f.directory,'release.json'),transport:{repository:BASELINE.repository,workflow:BASELINE.workflow,branch:BASELINE.branch,run:BASELINE.runID,commit:BASELINE.commit}};
}
test('historical compiler adoption retains raw reports and rejects changed compiler or testing inputs',t=>{
 const f=fixture(t),baseline=historical(f),before=json(baseline.report),adopt=()=>adoptCompiler({directory:f.directory,target,...baseline});assert.equal(adopt().languageReusable,true);assert.deepEqual(json(baseline.report),before);
 const files=readJSONFixture(f.directory,'.publication.json').files;put(f.directory,'README.md','new documentation');put(f.directory,'selfhost/toolchain/rebuild.kelft','new rebuild decisions');for(const row of files)if(['README.md','selfhost/toolchain/rebuild.kelft'].includes(row.path)){const bytes=fs.readFileSync(path.join(f.directory,row.path));Object.assign(row,{bytes:bytes.length,sha256:sha256(bytes)});}put(f.directory,'.publication.json',{files});assert.equal(adopt().languageReusable,true);
 put(f.directory,'tests/kelft/a.test.kelft','new test case');const testRow=files.find(row=>row.path==='tests/kelft/a.test.kelft');Object.assign(testRow,{bytes:13,sha256:sha256('new test case')});put(f.directory,'.publication.json',{files});assert.equal(adopt().languageReusable,false);
 for(const name of ['stdlib/shared.kelft','selfhost/toolchain/testing.kelft']){const original=fs.readFileSync(path.join(f.directory,name));put(f.directory,name,'changed implementation');const row=files.find(row=>row.path===name),prior={...row};Object.assign(row,{bytes:22,sha256:sha256('changed implementation')});put(f.directory,'.publication.json',{files});assert.throws(adopt,/source changed/);put(f.directory,name,original);Object.assign(row,prior);put(f.directory,'.publication.json',{files});}
 const wrong=structuredClone(baseline);wrong.report.snapshot.publicCommit=candidate;assert.throws(()=>adoptCompiler({directory:f.directory,target,...wrong}),/Unexpected retained/);
});
test('current package reports bind retained evidence, changed hosts/policies and new controls',t=>{
 const f=fixture(t),retained=historical(f),adoption=adoptCompiler({directory:f.directory,target,...retained}),compiler=retained.report.generations[2].compiler,policies=retained.report.generations[2].policies,hosts={coordinator:sha256('updated host'),boundary:f.seed.producer.boundarySHA256},expected={id:h,version:'0.1.0-alpha.2',seeds:{[target]:{manifestSHA256:h,compilerSHA256:compiler.sha256,policies,hosts}},components:{[target]:{coreSources:adoption.coreSources,host:h,policies:{rebuild:h}}}},report={schema:'kelft.release-qualification/2',status:'passed',target,snapshot:expected,seedManifestSHA256:h,retained,adoption,refresh:{target,hostInputSHA256:h,policyInputSHA256:h,policy:{first:policies.rebuild,second:policies.rebuild},evidence:{metadata:{status:'passed'},policy:{status:'passed'}}},installation:{compiler,policies,hosts},coverage:retained.report.coverage,coverageMode:'retained',extracted:{...retained.report.extracted,releaseVersion:expected.version},reproduciblePackage:true,emptyRuntimePATH:true,artifact:{sha256:h}};validateQualification(report,expected);
 for(const edit of [r=>r.retained.transport.repository='foreign/compiler',r=>r.retained.report.coverage.tests.failed++,r=>r.refresh.policy.second={...policies.rebuild,bytes:1},r=>r.refresh.hostInputSHA256=sha256('stale'),r=>r.installation.hosts={},r=>r.adoption.languageReusable=false,r=>r.extracted.checks.pop(),r=>r.seedManifestSHA256=sha256('stale')]){const copy=structuredClone(report);edit(copy);assert.throws(()=>validateQualification(copy,expected));}assert.equal(retained.report.snapshot.version,'0.1.0-alpha.1');
});
test('unrelated destination documentation is preserved and dependency drift stops before writes',async t=>{
 for(const dependency of [false,true]){const f=fixture(t),state=apiFixture(f),name=dependency?'LICENSE':'README.md',data=Buffer.from('new destination content');state.blobs.set(oid(data),data);state.baseFiles.get(name).sha=oid(data);const metadata=readJSONFixture(f.directory,'.publication.json');Object.assign(metadata.files.find(row=>row.path===name),{bytes:data.length,sha256:sha256(data)});const bytes=json(metadata);state.blobs.set(oid(bytes),bytes);state.baseFiles.get('.publication.json').sha=oid(bytes);const report=makeUpdate({...f,target,updates:delta(f),...f.context}),action=createSeedPR({api:state.api,directory:f.directory,updates:delta(f),reports:[report],context:f.context});if(dependency){await assert.rejects(action,/drift/);assert.equal(state.calls.some(row=>row.method==='POST'),false);}else{assert.equal((await action).status,'pull-request');assert.equal(state.calls.find(row=>row.method==='POST'&&row.url.endsWith('/git/trees')).body.tree.some(row=>row.path==='README.md'),false);}}
});
test('PR readback tampering and unexpected automation branches are rejected without overwrites',async t=>{
 for(const kind of ['readback','branch','moved']){const f=fixture(t),state=apiFixture(f),report=makeUpdate({...f,target,updates:delta(f),...f.context});let reads=0;const api=async(method,url,body,options)=>{if(kind==='branch'&&method==='GET'&&url.includes('/git/ref/heads/automation/'))return {object:{sha:state.head}};if(kind==='moved'&&method==='GET'&&url.endsWith('/git/ref/heads/dev')&&++reads>1)return {object:{sha:candidate}};const result=await state.api(method,url,body,options);if(kind==='readback'&&method==='GET'&&/\/pulls\/1$/.test(url))return {...result,head:{...result.head,sha:candidate}};return result;};await assert.rejects(createSeedPR({api,directory:f.directory,updates:delta(f),reports:[report],context:f.context}));assert.equal(state.calls.some(row=>row.method==='PATCH'||row.method==='DELETE'),false);}
});
test('split refresh inventory rejects unaccounted policy and producer changes',t=>{
 for(const kind of ['policy','producer','extra','destination']){const f=fixture(t),updates=delta(f),name='bootstrap/'+target+'/seed.json',seed=JSON.parse(updates.get(name).data);if(kind==='producer')seed.producer.coordinatorSHA256=h;if(kind==='policy')seed.files.push({path:'rootfs/policies/rebuild',sha256:h,bytes:7,mode:493});if(kind==='extra')updates.set('bootstrap/'+target+'/parts/'+h.slice(7),{data:Buffer.from('unlisted'),mode:420});updates.set(name,{data:json(seed),mode:420});const report=makeUpdate({...f,target,updates,...f.context});if(kind==='destination')put(f.directory,'bootstrap/'+target+'/bin/kelft','locally altered');assert.throws(()=>validateUpdate(report,name=>updates.get(name).data,f.directory,f.identity));}
});

for(const profile of TARGETS)test('policy probes use native grant contracts and file capabilities: '+profile,t=>{
 const project=scratch(t),installation=scratch(t),policy=path.join(installation,'policy');fs.writeFileSync(policy,'native policy');
 const execute=(bad=false)=>{let calls=0;const result=policyProbes({installation,policy,target:profile,project,logs:project,run:(file,args,cwd,logs,name,exit)=>{
  assert.equal(exit,0);assert.equal(file,path.join(installation,'bin/kelft-boundary'+(profile.startsWith('windows')?'.exe':'')));
  assert.equal(args.includes('--installed-root'),!profile.startsWith('linux'));assert.equal(args.includes('--write'),false);
  const grant=args[args.indexOf('--read')+1],guest=args.at(-1);const input=path.join(project,'policy-input');assert.ok(fs.statSync(input).isDirectory());assert.equal(grant,profile.startsWith('linux')?input:path.join(input,'request.json'));assert.equal(fs.statSync(grant).isDirectory(),profile.startsWith('linux'));assert.deepEqual(fs.readdirSync(input),['request.json']);assert.equal(guest,'/project/policy-input/request.json');
  assert.deepEqual(JSON.parse(args[args.indexOf('--policy')+1]),{read:[guest],write:[],execute:false});assert.equal(path.dirname(args[args.indexOf('--result')+1]),project);
  const request=readJSONFixture(input,'request.json');calls++;return {stdout:JSON.stringify(calls===3?{exit:bad?0:1,error:{code:'REBUILD_INPUT'}}:{release:request.sourceRelease??request.installedRelease})};
 }});assert.equal(result.cases,3);assert.equal(calls,3);};execute();assert.throws(()=>execute(true),/Native metadata policy differs/);
});
function metadataFixture(t,profile,{failure,wrongExit,wrongDiagnostic}={}){
 const installation=scratch(t),directory=scratch(t),project=scratch(t),release={schema:'kelft.compiler-version/1',version:'0.1.0-alpha.2',coreVersion:'0.1',intentVersion:'0.2'},file=path.join(installation,'release.json');put(directory,'release.json',release);put(installation,'release.json',release);const original=fs.readFileSync(file),calls=[];
 const run=(cli,args,cwd,logs,name,expected=0)=>{
  calls.push(name);assert.equal(cli,path.join(installation,'bin/kelft'+(profile.startsWith('windows')?'.exe':'')));assert.equal(cwd,project);
  if(name===failure)throw Error('injected '+name);
  if(['version','doctor','malformed','oversized','legacy-version'].includes(name))assert.equal(readJSONFixture(project,'release.json').version,'9.9.9');
  if(name==='version'){assert.deepEqual(readJSONFixture(installation,'release.json'),release);return {stdout:'kelft 0.1.0-alpha.2; native\n'};}
  if(name==='doctor')return {stdout:JSON.stringify({release})};
  if(name==='malformed'||name==='oversized'){
   assert.equal(expected,125);assert.equal(fs.readFileSync(file,'utf8'),name==='malformed'?'{':'x'.repeat(65537));return {status:wrongExit?1:125,stderr:wrongDiagnostic?'error[K0600]: unrelated failure\n':'error[K0600]: invalid compiler release metadata\r\n'};
  }
  if(name==='legacy-version'){assert.equal(fs.existsSync(file),false);return {stdout:'kelft 0.1.0-alpha.1; legacy\n'};}
  assert.deepEqual(fs.readFileSync(file),original);assert.equal(fs.existsSync(path.join(project,'release.json')),false);
  if(name==='rebuild-rejected'){assert.equal(expected,64);assert.deepEqual(args,['rebuild','--unknown']);return {status:64};}
  assert.equal(name,'hello');assert.deepEqual(args,['run','hello.kelft','--project-root',project]);assert.match(fs.readFileSync(path.join(project,'hello.kelft'),'utf8'),/Hello, Kelft!/);return {stdout:'Hello, Kelft!\n'};
 };return {run,installation,directory,project,file,original,calls};
}
for(const profile of TARGETS)test('complete metadata checks and restoration: '+profile,t=>{
 const f=metadataFixture(t,profile),result=metadataChecks(f.installation,f.directory,f.project,f.project,{run:f.run,target:profile});assert.equal(result.status,'passed');assert.deepEqual(f.calls,['version','doctor','malformed','oversized','legacy-version','rebuild-rejected','hello']);assert.deepEqual(fs.readFileSync(f.file),f.original);
 for(const failure of ['version','doctor','malformed','oversized','legacy-version','rebuild-rejected','hello']){const f=metadataFixture(t,profile,{failure});assert.throws(()=>metadataChecks(f.installation,f.directory,f.project,f.project,{run:f.run,target:profile}),/injected/);assert.deepEqual(fs.readFileSync(f.file),f.original);assert.equal(fs.existsSync(path.join(f.project,'release.json')),false);}
 for(const bad of [{wrongExit:true},{wrongDiagnostic:true}]){const f=metadataFixture(t,profile,bad);assert.throws(()=>metadataChecks(f.installation,f.directory,f.project,f.project,{run:f.run,target:profile}),/Metadata rejection/);assert.deepEqual(fs.readFileSync(f.file),f.original);}
});
test('corresponding source bundles retain the original archive and current inputs',t=>{
 const f=fixture(t),original=tarGzip([{path:'host/old.rs',data:Buffer.from('original host')},{path:'selfhost/core.kelft',data:Buffer.from('original compiler')},{path:'NOTICE',data:Buffer.from('required notice')}]),name='bootstrap/sources/'+target+'.tar.gz';put(f.directory,name,original);f.seed.sources={file:'../sources/'+target+'.tar.gz',sha256:sha256(original)};const first=sourceBundle(f.directory,target,f.seed,null),second=sourceBundle(f.directory,target,f.seed,null);assert.deepEqual(first,second);const rows=readTar(zlib.gunzipSync(first)),retained=rows.find(row=>row.path.startsWith('retained-seed/'));assert.deepEqual(retained.data,original);assert.equal(rows.find(row=>row.path==='host/driver/src/installed_cli.rs').data.toString(),'metadata implementation');assert.equal(rows.find(row=>row.path==='NOTICE').data.toString(),'required notice');assert.deepEqual(sourceBundle(f.directory,target,f.seed,null,{hostBuilt:false}),original);
});
test('refresh artifacts require exact manual public producers and ZIP identities',async t=>{
 const directory=path.join(scratch(t),'seed-refresh-'+target+'-attempt-1');fs.mkdirSync(directory);put(directory,'refresh.json',{status:'passed'});const bytes=zip([{path:'refresh.json',data:fs.readFileSync(path.join(directory,'refresh.json'))}]),run={status:'in_progress',head_branch:'dev',path:BASELINE.workflow,event:'workflow_dispatch',head_repository:{full_name:BASELINE.repository},head_sha:candidate};let id=9,artifactPatch={};const fetcher=async url=>Response.json(url.includes('/artifacts?')?{artifacts:[]}:{...run});const transportFetch=async url=>{if(url.endsWith('/zip'))return new Response(bytes);if(url.includes('/actions/runs/7'))return Response.json(run);return Response.json({id,name:path.basename(directory),workflow_run:{id:7,head_sha:candidate},digest:sha256(bytes),size_in_bytes:bytes.length,...artifactPatch});};const args={directory,target,runID:7,artifactID:id,token:'test-token',repository:BASELINE.repository,workflow:BASELINE.workflow,branch:'dev',expectedCommit:candidate,seedRefresh:true,fetcher:transportFetch};assert.equal((await authenticateRemoteArtifact(args)).commit,candidate);run.event='pull_request';await assert.rejects(authenticateRemoteArtifact(args),/manual public/);run.event='workflow_dispatch';artifactPatch={expired:true};await assert.rejects(authenticateRemoteArtifact(args),/expired/);artifactPatch={name:'linux-x86_64-attempt-1'};await assert.rejects(authenticateRemoteArtifact(args),/producer or target/);await assert.rejects(authenticateRemoteArtifact({...args,artifactID:null,fetcher}),/identity required/);
});
test('workflow permissions, native cost limits and main rules match the operator policy',()=>{
 const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..'),release=fs.readFileSync(path.join(root,'.github/workflows/release.yml'),'utf8'),verify=fs.readFileSync(path.join(root,'.github/workflows/verify.yml'),'utf8'),rules=readJSONFixture(root,'.github/main.ruleset.json');assert.match(release,/options: \[verify, refresh-seeds, prepare, resume-draft, publish\]/);const native=release.split('\n  refresh-seeds:')[1].split('\n  seed-pr:')[0];assert.match(native,/max-parallel: 2/);assert.match(native,/contents: read/);assert.doesNotMatch(native,/contents: write|pull-requests: write/);const pr=release.split('\n  seed-pr:')[1].split('\n  draft:')[0];assert.match(pr,/contents: write/);assert.match(pr,/pull-requests: write/);assert.match(verify,/needs.source.outputs.seed_only != 'true'/);assert.deepEqual(rules.bypass_actors,[]);assert.equal(rules.enforcement,'active');assert.equal(rules.rules.find(row=>row.type==='pull_request').parameters.required_approving_review_count,0);assert.equal(rules.rules.find(row=>row.type==='required_status_checks').parameters.strict_required_status_checks_policy,true);
});

test('Ubuntu seed migration requires each exact reviewed artifact on the matching architecture',()=>{
 const [binary,descriptor]=Object.values(boundaryFor(target).files);
 const request=[target,binary.before,binary.after,descriptor.before,descriptor.after];
 assert.equal(reviewedBoundaryChange(...request),true);
 for(let i=0;i<request.length;i++){
  const wrong=[...request];wrong[i]=i===0?'linux-arm64':h;
  assert.equal(reviewedBoundaryChange(...wrong),false);
 }
 assert.equal(reviewedBoundaryChange(...request.slice(0,4)),false);
});
test('Ubuntu seed smoke evidence requires a granted read and a capability denial',t=>{
 for(const denied of ['error[KRT_CAPABILITY]','missing file']){
  const dir=scratch(t),calls=[];
  const run=(cli,args,name,exit)=>{calls.push([name,exit]);return {stdout:name==='granted-read'?'granted-sentinel':'',stderr:denied};};
  if(denied==='missing file')assert.throws(()=>probeBoundary(dir,dir,run),/Withheld file denial/);
  else assert.equal(probeBoundary(dir,dir,run).withheldRead,'KRT_CAPABILITY');
  assert.deepEqual(calls,[['doctor-ubuntu',undefined],['granted-read',undefined],['withheld-read',1]]);
 }
});
test('static libc update admits only the archive reviewed for this architecture',t=>{
 const dir=scratch(t),names=['libc.a','libgcc.a','libgcc_eh.a'];
 put(dir,'bootstrap/sources/dependencies/'+target+'/index.json',{files:names.map(name=>({path:'/sdk/'+name,role:'static runtime',sha256:sha256(name)}))});
 put(dir,'host/native/linux-static-glibc/packages.json',{amd64:{deb:'x64.deb',debSHA256:h,archiveSHA256:sha256('reviewed')}});
 const inspect=file=>({bytes:1,sha256:path.basename(file)==='libc.a'?sha256('reviewed'):sha256(path.basename(file))});
 assert.equal(staticRuntimeInputs(dir,target,inspect)[0].package,'x64.deb');
 assert.throws(()=>staticRuntimeInputs(dir,target,()=>({bytes:1,sha256:sha256('reviewed')})),/explicit dependency/);
});

test('independent PR review rejects a forged evidence reuse claim before writing seed files',t=>{
 const f=fixture(t),baseline=historical(f),adoption=adoptCompiler({directory:f.directory,target,...baseline});
 const seedPath='bootstrap/'+target+'/seed.json',prior=fs.readFileSync(path.join(f.directory,seedPath));
 const record='bootstrap/'+target+'/provenance/refresh.json',delta=new Map([[record,{data:json({adoption})}]]);
 verifyDeltaEvidence(f.directory,target,delta,baseline);
 delta.get(record).data=json({adoption:{...adoption,languageReusable:!adoption.languageReusable}});
 assert.throws(()=>verifyDeltaEvidence(f.directory,target,delta,baseline),/independent review/);
 assert.deepEqual(fs.readFileSync(path.join(f.directory,seedPath)),prior);
});

test('native seed policy contract cases',()=>{
 const cases=JSON.parse(fs.readFileSync(new URL('./seed-policy-cases.json',import.meta.url)));
 for(const {name,request,expected} of cases)assert.equal(runSeedRequest(request),expected,name);
});

test('received report claiming success for a protected write is rejected before reading its payload',t=>{
 const f=fixture(t),report=makeUpdate({...f,target,updates:delta(f),...f.context});
 const name='bootstrap/'+target+'/rootfs/compiler',original=fs.readFileSync(path.join(f.directory,name));
 report.files.unshift({path:name,before:sha256(original),after:h,bytes:7,mode:0o755});
 const {id,...body}=report;report.id=hash(body);
 let reads=0;
 assert.throws(()=>validateUpdate(report,()=>{reads++;return Buffer.alloc(7);},f.directory,f.identity),/Unexpected or duplicate seed update/);
 assert.equal(reads,0);
 assert.deepEqual(fs.readFileSync(path.join(f.directory,name)),original);
});
test('ARM64 refresh application requires complete confinement evidence before reading payloads',t=>{
 const target='linux-arm64',f=fixture(t,target);
 const report=makeUpdate({...f,target,updates:new Map(),...f.context});
 const probes={doctor:true,grantedRead:true,withheldRead:'KRT_CAPABILITY'};
 for(const missing of Object.keys(probes)){
  const ubuntuBoundary={...probes};delete ubuntuBoundary[missing];
  const evidence={...report.evidence,boundaryRetained:false,ubuntuBoundary};
  const {id,...body}={...report,evidence};
  assert.throws(()=>validateUpdate({...body,id:hash(body)},()=>assert.fail('read before evidence validation'),f.directory,f.identity),/Incomplete focused refresh evidence/);
 }
});

test('preflight and refresh schedule native tools for the same component changes',()=>{
 const component={host:'host',policies:{rebuild:'policy'}};
 const prior={hostInputSHA256:'host',policyInputSHA256:'policy'};
 for(const target of ['linux-arm64','linux-x86_64']){
  const {before,after}=boundaryFor(target).files['bin/kelft-boundary'];
  assert.deepEqual(refreshBuildPlan(target,before,component,prior),{migrateBoundary:true,policyBuilt:false,hostBuilt:true});
  assert.deepEqual(refreshBuildPlan(target,after,component,prior),{migrateBoundary:false,policyBuilt:false,hostBuilt:false});
 }
 for(const target of ['macos-arm64','macos-x86_64','windows-arm64','windows-x86_64']){
  assert.equal(refreshBuildPlan(target,'retained',component,prior).hostBuilt,false);
  assert.equal(refreshBuildPlan(target,'retained',component,{...prior,hostInputSHA256:'old'}).hostBuilt,true);
  assert.deepEqual(refreshBuildPlan(target,'retained',component,null),{migrateBoundary:false,policyBuilt:true,hostBuilt:true});
  assert.deepEqual(refreshBuildPlan(target,'retained',component,{...prior,policyInputSHA256:'old'}),{migrateBoundary:false,policyBuilt:true,hostBuilt:true});
 }
});

test('macOS refresh checks use the target architecture, SDK tools and native policy',()=>{
 for(const [target,arch,machine] of [['macos-arm64','arm64','arm64'],['macos-x86_64','x64','x86_64']]){
  const accessed=[],host={platform:'darwin',arch,exec:(tool,args)=>tool==='/usr/bin/uname'?machine:args.includes('--show-sdk-version')?'15.1':'/test/'+args.at(-1),access:file=>accessed.push(file),policy:(...args)=>{assert.deepEqual(args,['metadata','bootstrap/seeds.json']);return 'allow';}};
  checkMacRefreshHost(target,true,host);
  assert.deepEqual(accessed,['/test/--show-sdk-path','/test/clang','/test/ld','/test/codesign_allocate','/usr/bin/codesign']);
  assert.throws(()=>checkMacRefreshHost(target,true,{...host,arch:'wrong'}),/architecture/);
  assert.throws(()=>checkMacRefreshHost(target,true,{...host,exec:(tool,args)=>args.includes('--show-sdk-version')?'13.3':host.exec(tool,args)}),/compatible SDK/);
  assert.throws(()=>checkMacRefreshHost(target,true,{...host,access:file=>{if(file.endsWith('/ld'))throw Error('missing ld');}}),/missing ld/);
  assert.throws(()=>checkMacRefreshHost(target,false,{...host,policy:()=>'reject'}),/bootstrap failed/);
 }
});

test('native policy bootstrap accepts an aliased temporary parent',t=>{
 if(process.platform==='linux')return t.skip('Linux runs a prebuilt policy');
 const parent=scratch(t),alias=path.join(parent,'temp-alias'),physical=path.join(parent,'physical');
 fs.mkdirSync(physical);fs.symlinkSync(physical,alias,'junction');
 const module=new URL('../scripts/seed-policy.mjs',import.meta.url);
 const result=spawnSync(process.execPath,['--input-type=module','-e',
  'import {seedDecision} from '+JSON.stringify(module.href)+';console.log(seedDecision("metadata","bootstrap/seeds.json"));'],
  {env:{...process.env,TMPDIR:alias,TMP:alias,TEMP:alias},encoding:'utf8',timeout:180000});
 assert.equal(result.status,0,result.stderr||result.error?.message);
 assert.equal(result.stdout.trim(),'allow');
});
