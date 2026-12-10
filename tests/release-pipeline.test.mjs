import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import path from 'node:path';import os from 'node:os';
import {sha256,json} from '../scripts/common.mjs';import {TARGETS,fileIdentity,validateQualification,assembleManifest,validateReleaseContext} from '../scripts/release-contracts.mjs';import {checkDraft,publishDraft,prepareDraft,releaseTransport,verifyAttestation} from '../scripts/release-github.mjs';
import {validateReuseInputs,reusableCoverage,retainedInputs} from '../scripts/release-reuse.mjs';
import {candidateTimeoutContract,prepareSeedLauncher} from '../scripts/release.mjs';
import {readTimeoutReceipt} from '../scripts/release-checks.mjs';
import {authenticateRemoteArtifact} from '../scripts/release-artifact.mjs';
import {zip} from '../scripts/archive.mjs';
const eligible={releaseEligible:true,eligibility:{scope:'qualified-alpha',checks:Object.fromEntries(['publicSource','sourceInventory','dependencyReview','qualification','reproduciblePackages','packageIntegrity','hostFeatures'].map(key=>[key,true]))}};
test('Linux package qualification installs indexed boundary packages before authenticating the receipt',()=>{
 const workflow=fs.readFileSync(new URL('../.github/workflows/release.yml',import.meta.url),'utf8');
 const native=workflow.match(/^  native:\r?\n([\s\S]*?)(?=^  [\w-]+:)/m)[1];
 const receipt=native.indexOf('scripts/prepare-ubuntu-boundary.py');
 assert.ok(receipt>0);
 const preparation=native.slice(0,receipt);
 const install=preparation.match(/sudo apt-get install ([^\r\n]+)/);
 assert.ok(install && preparation.indexOf('sudo apt-get update')>=0 && preparation.indexOf('sudo apt-get update')<install.index);
 for(const name of ['bubblewrap','libc6','libcap2','libselinux1','libpcre2-8-0']){
   assert.ok(install[1].split(/\s+/).includes(name),'Missing indexed boundary package '+name);
 }
});
test('Intel timeout qualification distinguishes startup failure from candidate execution',t=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'kelft-timeout-'));
 t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
 const result=path.join(directory,'limit.json'),target='macos-x86_64';
 const probe={stdout:'timeout-probe-started\n',stderr:'error[K0600]: Resource temporarily unavailable (os error 35)'};
 assert.throws(()=>readTimeoutReceipt(result,probe,target),/receipt missing: .*os error 35/);
 fs.writeFileSync(result,json({elapsedMs:100}));
 assert.throws(()=>readTimeoutReceipt(result,probe,target),/before its execution deadline/);
 fs.writeFileSync(result,json({elapsedMs:2010}));
 assert.throws(()=>readTimeoutReceipt(result,{...probe,stdout:''},target),/before its execution deadline/);
 assert.equal(readTimeoutReceipt(result,probe,target).elapsedMs,2010);
});
const h=sha256('identity'),artifact={sha256:h,bytes:10},hosts={coordinator:h,boundary:h},policies={rebuild:artifact,testing:artifact};
function fixtures(){const snapshot={id:h,version:'0.1.0-alpha.1',publicCommit:'a'.repeat(40),compilerSourcesSHA256:h,seeds:Object.fromEntries(TARGETS.map(target=>[target,{manifestSHA256:h,compilerSHA256:h,hosts}]))};const reports=TARGETS.map(target=>({schema:'kelft.release-qualification/1',target,status:'passed',snapshot,seedManifestSHA256:h,generations:[{name:'S1',compiler:artifact,hosts},...['S2','S3'].map(name=>({name,compiler:artifact,object:artifact,policies,hosts,sourceInventorySHA256:h,producerCompilerSHA256:h,independentSourceCopy:name==='S3'}))],coverage:{tests:{failed:0,passed:38,cases:Array.from({length:38},(_,i)=>'test-'+i)},corpus:{failed:0,passed:53,cases:Array.from({length:53},(_,i)=>'case-'+i)}},emptyRuntimePATH:true,reproduciblePackage:true,extracted:{status:'passed',compilerSourceEdit:{status:'passed',actualIdentityReported:true,changedDiagnosticObserved:true},checks:['cli','hello','diagnostics','unicode-paths','source-edit','tampered-runtime','confinement','resource-limit','descendant-cleanup'].map(name=>({name,status:'passed'}))},artifact:{file:target+'.tar.gz',...artifact}}));return {snapshot,reports};}
test('release evidence rejects stale snapshots, missing native coverage and unequal or unrelated generations',()=>{const {snapshot,reports}=fixtures();validateQualification(reports[0],snapshot);for(const change of [r=>r.snapshot={id:sha256('stale')},r=>r.generations[2].compiler={...artifact,sha256:sha256('other')},r=>r.generations[2].hosts={},r=>r.generations[2].producerCompilerSHA256=sha256('wrong'),r=>r.coverage.tests.passed=5,r=>r.coverage.corpus.cases[1]=r.coverage.corpus.cases[0],r=>r.extracted.checks.pop(),r=>r.generations[1].sourceInventorySHA256=sha256('changed')]){const copy=structuredClone(reports[0]);change(copy);assert.throws(()=>validateQualification(copy,snapshot));}
 const assets=[...reports.map(row=>row.artifact),{file:'kelft-v0.1.0-alpha.1-source.tar.gz',...artifact}];assert.equal(assembleManifest(reports,snapshot,assets).targets.length,6);assert.throws(()=>assembleManifest(reports.slice(1),snapshot,assets),/Six/);assert.throws(()=>assembleManifest([...reports.slice(1),reports[1]],snapshot,assets),/Duplicate/);assert.throws(()=>assembleManifest(reports,snapshot,assets.slice(1)),/differs/);
});
const context={repository:'kelftlang/kelft',ref:'refs/heads/main',candidate:'a'.repeat(40),workflowCommit:'a'.repeat(40),version:'0.1.0-alpha.1',tag:'v0.1.0-alpha.1',tagCommit:'a'.repeat(40),onMain:true,sourceVerified:true};
test('release operations reject private origin, dev workflows and missing or mismatched tags',()=>{validateReleaseContext(context);for(const change of [{repository:'private/repo'},{ref:'refs/heads/dev'},{tagCommit:'b'.repeat(40)},{candidate:''},{onMain:false},{workflowCommit:'b'.repeat(40)}])assert.throws(()=>validateReleaseContext({...context,...change}));validateReleaseContext({...context,workflowCommit:'b'.repeat(40)},{publish:true});});

test('generation continuation rejects changed sources, fixtures, runtime inputs and incomplete evidence',()=>{
 const {snapshot,reports}=fixtures(),rows=[{path:'selfhost/a.kelft',sha256:h,bytes:10},{path:'tests/fixtures/example.kelft',sha256:h,bytes:10},{path:'scripts/release.mjs',sha256:h,bytes:10}];
 snapshot.sourceInventorySHA256=sha256(JSON.stringify(rows));snapshot.id=sha256(json(Object.fromEntries(Object.entries(snapshot).filter(([key])=>key!=='id'))));
 const previous=structuredClone(reports[0]);previous.snapshot=structuredClone(snapshot);
 const inputs={schema:'kelft.release-inputs/1',files:rows},current=structuredClone(snapshot),changed=structuredClone(rows);changed[2].sha256=sha256('new orchestration');current.sourceInventorySHA256=sha256(JSON.stringify(changed));
 assert.equal(validateReuseInputs(previous,inputs,current,changed).length,1);
 for(const index of [0,1]){const invalid=structuredClone(changed);invalid[index].sha256=sha256('changed implementation');const candidate={...current,sourceInventorySHA256:sha256(JSON.stringify(invalid))};assert.throws(()=>validateReuseInputs(previous,inputs,candidate,invalid),/implementation or fixture changed/);}
 assert.throws(()=>validateReuseInputs(previous,inputs,{...current,seedAssetsSHA256:sha256('different SDK')},changed),/Generation input changed/);
 const partial=structuredClone(previous);partial.generations.pop();assert.equal(validateReuseInputs(partial,inputs,current,changed).length,1);partial.generations.pop();assert.throws(()=>validateReuseInputs(partial,inputs,current,changed),/Retained S2 generation/);
 const failed=structuredClone(previous);failed.coverage.corpus.failed=1;assert.equal(reusableCoverage(failed.coverage.corpus,53),false);assert.equal(reusableCoverage(previous.coverage.corpus,53),true);assert.equal(reusableCoverage(undefined,38),false);
 const drift=structuredClone(inputs);drift.files[0].bytes++;assert.throws(()=>validateReuseInputs(previous,drift,current,changed),/Retained source inventory differs/);
});

test('continuation selects the latest completed generation and retains unsuccessful attempts',t=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'kelft-release-attempts-'));t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
 for(const [name,length]of [['linux-x86_64-attempt-1',3],['linux-x86_64-attempt-2',2],['linux-x86_64-attempt-3',1],['linux-arm64-attempt-9',3]]){fs.mkdirSync(path.join(directory,name));fs.writeFileSync(path.join(directory,name,'qualification.json'),JSON.stringify({generations:Array.from({length},()=>({}))}));}
 assert.equal(retainedInputs(directory,'linux-x86_64'),path.join(directory,'linux-x86_64-attempt-2'));assert.equal(retainedInputs(directory,'windows-x86_64'),null);assert.equal(fs.readdirSync(directory).length,4);assert.throws(()=>retainedInputs(directory,'../other'),/Known native target/);
});

test('seed launchers authenticate copies and restore execution modes without changing the seed',t=>{
 const directory=fs.mkdtempSync(path.join(os.tmpdir(),'kelft-release-launcher-'));t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
 const suffix=process.platform==='win32'?'.exe':'',seed=path.join(directory,'seed'),source=path.join(seed,'bin/kelft'+suffix);fs.mkdirSync(path.dirname(source),{recursive:true});fs.writeFileSync(source,'authenticated seed',{mode:0o644});
 const launcher=prepareSeedLauncher(seed,path.join(directory,'starter'),fileIdentity(source).sha256);assert.deepEqual(fs.readFileSync(launcher),fs.readFileSync(source));if(process.platform!=='win32'){assert.equal(fs.statSync(launcher).mode&0o777,0o700);assert.equal(fs.statSync(source).mode&0o777,0o644);}
 assert.throws(()=>prepareSeedLauncher(seed,path.join(directory,'wrong'),sha256('modified seed')),/launcher differs/);
 for(const target of TARGETS)assert.deepEqual(candidateTimeoutContract(target),{...(target.startsWith('linux-')?{exit:124,boundaryFailure:124}:{exit:125,boundaryFailure:1}),timeoutMs:target==='macos-x86_64'?2000:100,protocolMemoryBytes:1073741824});
});

test('retained CI artifacts require their original workflow, source revision, digest and downloaded members',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'kelft-proof-transport-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));const directory=path.join(root,'linux-x86_64-attempt-1');fs.mkdirSync(directory);fs.writeFileSync(path.join(directory,'qualification.json'),'retained evidence');
 const bytes=zip([{path:'qualification.json',data:Buffer.from('retained evidence')}]),repository='example/compiler',commit='a'.repeat(40),run={status:'in_progress',head_branch:'main',path:'.github/workflows/release.yml',head_repository:{full_name:repository},head_sha:commit};let artifactID=9,change={},downloads=0;
 const fetcher=async(url,options)=>{assert.equal(options.headers.Authorization,'Bearer test-token');assert.equal(options.headers.Accept,'application/vnd.github+json');assert.ok(url.startsWith('https://api.github.com/repos/'+repository+'/'));const artifact={id:artifactID,name:path.basename(directory),workflow_run:{id:7,head_sha:commit},digest:sha256(bytes),size_in_bytes:bytes.length,...change};if(url.endsWith('/zip')){downloads++;return new Response(bytes);}if(url.includes('/artifacts?'))return Response.json({artifacts:[artifact]});if(url.endsWith('/actions/runs/7'))return Response.json(run);return Response.json(artifact);};
 const args={directory,target:'linux-x86_64',runID:7,token:'test-token',repository,workflow:'.github/workflows/release.yml',branch:'main',expectedCommit:commit,fetcher};assert.equal((await authenticateRemoteArtifact(args)).files,1);assert.equal(downloads,1);
 run.path='.github/workflows/other.yml';await assert.rejects(authenticateRemoteArtifact(args),/Unexpected proof producer/);run.path=args.workflow;assert.equal(downloads,1);
 await assert.rejects(authenticateRemoteArtifact({...args,expectedCommit:'b'.repeat(40)}),/revision differs/);assert.equal(downloads,1);
 change={name:'linux-arm64-attempt-1'};await assert.rejects(authenticateRemoteArtifact({...args,artifactID:9}),/producer or target differs/);assert.equal(downloads,1);
 artifactID=10;change={digest:sha256('changed ZIP')};await assert.rejects(authenticateRemoteArtifact(args),/ZIP differs/);assert.equal(downloads,2);
});
test('draft publication authenticates downloaded bytes and signatures before its sole mutation',async t=>{const root=fs.mkdtempSync(path.join(os.tmpdir(),'kelft-draft-test-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));for(const [name,data]of [['compiler.zip','compiler'],['release-manifest.json','manifest'],['attestations.json','signed bundle']])fs.writeFileSync(path.join(root,name),data);const manifest={...eligible,version:context.version,tag:context.tag,prerelease:true,snapshot:{publicCommit:context.candidate},assets:[{file:'compiler.zip',...fileIdentity(path.join(root,'compiler.zip'))}]},manifestIdentity=fileIdentity(path.join(root,'release-manifest.json')),assets=['compiler.zip','release-manifest.json','attestations.json'].map((name,i)=>({id:i+1,name,size:fs.statSync(path.join(root,name)).size,digest:'sha256:'+i})),release={id:1,draft:true,prerelease:true,tag_name:context.tag},calls=[],signed=[];
 const api=async(method,url,body)=>{calls.push({method,url,body});if(url.includes('/environments/'))return {protection_rules:[{type:'required_reviewers',reviewers:[{id:1}]}]};if(url.includes('/git/ref/tags/'))return {ref:'refs/tags/'+context.tag,object:{type:'commit',sha:context.candidate}};if(method==='PATCH'){assert.equal(body.tag_name,context.tag);release.draft=false;return release;}if(url.endsWith('/assets?per_page=100'))return assets;return release;},download=async row=>path.join(root,row.name),verify=async(file,bundle,commit)=>{assert.equal(commit,context.candidate);assert.equal(bundle,path.join(root,'attestations.json'));signed.push(path.basename(file));};
 await publishDraft({context,api,manifest,manifestIdentity,releaseID:1,download,verify});release.draft=true;assert.deepEqual(signed,['compiler.zip','release-manifest.json']);assert.equal(calls.filter(row=>row.method==='PATCH').length,1);
 calls.length=0;fs.writeFileSync(path.join(root,'compiler.zip'),'tampered');await assert.rejects(publishDraft({context,api,manifest,manifestIdentity,releaseID:1,download,verify}),/differs/);assert.equal(calls.some(row=>row.method==='PATCH'),false);fs.writeFileSync(path.join(root,'compiler.zip'),'compiler');
 await assert.rejects(publishDraft({context,api,manifest,manifestIdentity,releaseID:1,download,verify:async()=>{throw Error('bad signature');}}),/bad signature/);assert.equal(calls.some(row=>row.method==='PATCH'),false);
 assets.push({id:4,name:'unexpected',size:1});await assert.rejects(checkDraft({api,release,manifest,manifestIdentity,download,verify}),/asset set/);assets.pop();
 let lists=0;const raced=async(method,url,body)=>{if(url.endsWith('/assets?per_page=100'))return ++lists===1?structuredClone(assets):assets.map(row=>({...row,id:row.id+10}));return api(method,url,body);};await assert.rejects(publishDraft({context,api:raced,manifest,manifestIdentity,releaseID:1,download,verify}),/changed/);assert.equal(calls.some(row=>row.method==='PATCH'),false);
});
test('draft preparation rejects local tampering before creating a release',async t=>{const root=fs.mkdtempSync(path.join(os.tmpdir(),'kelft-prepare-test-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));for(const name of ['compiler.zip','release-manifest.json','attestations.json'])fs.writeFileSync(path.join(root,name),name);const manifest={...eligible,version:context.version,tag:context.tag,prerelease:true,snapshot:{publicCommit:context.candidate},assets:[{file:'compiler.zip',sha256:sha256('wrong'),bytes:12}]};const calls=[],api=async(method,url)=>{calls.push(method);return url.includes('/environments/')?{protection_rules:[{type:'required_reviewers',reviewers:[{id:1}]}]}:[];};await assert.rejects(prepareDraft({context,api,manifest,directory:root,verify:async()=>{},upload:async()=>{},download:async()=>{}}),/changed/);assert.equal(calls.includes('POST'),false);await assert.rejects(prepareDraft({context,api:async()=>({protection_rules:[]}),manifest,directory:root}),/required reviewers/);});

test('downloaded JSON and JSONL bundles reach the verifier unchanged with supported suffixes',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'kelft-downloaded-bundles-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 for(const extension of ['.json','.jsonl']){
  const directory=path.join(root,extension.slice(1));fs.mkdirSync(directory);
  const data=Buffer.from('{"bundle":"signed bytes"}\n'),payload=Buffer.from('compiler image'),calls=[];
  const transport=releaseTransport('test-token',directory,{fetcher:async(url,options)=>{assert.equal(options.headers.Authorization,'Bearer test-token');assert.equal(options.headers.Accept,'application/octet-stream');assert.equal(options.method,undefined);calls.push(url);return new Response(url.endsWith('/11')?data:payload);}});
  const bundle=await transport.download({id:11,name:'attestations'+extension,size:data.length}),file=await transport.download({id:12,name:'compiler.tar.gz',size:payload.length});
  const run=(gh,args,options)=>{assert.equal(gh,'pinned-gh');assert.equal(path.extname(args[args.indexOf('--bundle')+1]),extension);assert.deepEqual(fs.readFileSync(bundle),data);assert.deepEqual(fs.readFileSync(args[2]),payload);assert.equal(args[args.indexOf('--repo')+1],'kelftlang/kelft');assert.equal(args[args.indexOf('--signer-workflow')+1],'kelftlang/kelft/.github/workflows/release.yml');for(const flag of ['--source-digest','--signer-digest'])assert.equal(args[args.indexOf(flag)+1],context.candidate);assert.equal(args[args.indexOf('--source-ref')+1],'refs/heads/main');assert.ok(args.includes('--deny-self-hosted-runners'));assert.deepEqual(options,{encoding:'utf8',timeout:120000,maxBuffer:4<<20,windowsHide:true});return {status:0,stdout:'[{"verified":true}]'};};
  assert.deepEqual(verifyAttestation(file,bundle,context.candidate,{gh:'pinned-gh',run}),[{verified:true}]);assert.equal(calls.length,2);
  const duplicate=await transport.download({id:11,name:'attestations'+extension,size:data.length});assert.notEqual(duplicate,bundle);assert.deepEqual(fs.readFileSync(duplicate),data);
 }
});

test('asset downloads confine remote names, use exclusive files and enforce exact bounded sizes',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'kelft-download-bounds-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));let body=Buffer.from('abc'),requests=0;
 const transport=releaseTransport('test-token',root,{fetcher:async(url,options)=>{requests++;assert.ok(url.startsWith('https://api.github.com/repos/kelftlang/kelft/'));assert.equal(options.headers.Authorization,'Bearer test-token');return new Response(body);}});
 for(const [i,name]of ['../../escape.json','..\\..\\escape.jsonl','/absolute.json','C:\\escape.json','evil.exe','file.json/../evil.sh','file.JSON'].entries()){
  const file=await transport.download({id:i+1,name,size:3});assert.equal(path.dirname(file),root);assert.match(path.basename(file),/^download-[a-f0-9-]{36}(?:\.jsonl?)?$/);assert.deepEqual(fs.readFileSync(file),body);
 }
 const before=requests;for(const asset of [{id:0,size:3},{id:1,size:0},{id:1,size:2*1024**3+1},{id:1.5,size:3},{id:1,size:NaN}])await assert.rejects(transport.download(asset),/Invalid asset/);assert.equal(requests,before);
 await assert.rejects(transport.download({id:30,name:'short.json',size:4}),/truncated/);body=Buffer.from('oversized');await assert.rejects(transport.download({id:31,name:'large.json',size:3}),/exceeds recorded bound/);
 const collision=path.join(root,'download-99-0.json');fs.writeFileSync(collision,'keep existing bytes');const fresh=releaseTransport('test-token',root,{nameID:()=>'99-0',fetcher:async()=>new Response('abc')});await assert.rejects(fresh.download({id:99,name:'bundle.json',size:3}),/EEXIST/);assert.equal(fs.readFileSync(collision,'utf8'),'keep existing bytes');
 const denied=releaseTransport('test-token',root,{fetcher:async()=>new Response('',{status:403})});await assert.rejects(denied.download({id:50,size:3}),/HTTP 403/);
});

test('verifier failures identify artifacts and bounded process diagnostics without tokens',t=>{
 const prior={GH_TOKEN:process.env.GH_TOKEN,GITHUB_TOKEN:process.env.GITHUB_TOKEN};t.after(()=>{for(const [key,value]of Object.entries(prior))if(value===undefined)delete process.env[key];else process.env[key]=value;});process.env.GH_TOKEN='secret-one';process.env.GITHUB_TOKEN='secret-two';
 const verify=result=>verifyAttestation('compiler.tar.gz','bundle.json',context.candidate,{run:()=>result});
 for(const result of [{status:1,stderr:'unsupported bundle: secret-one secret-two Bearer hidden-token ghp_123456789 github_pat_123456789'},{status:null,signal:'SIGTERM',stderr:'timed out'},{status:null,error:Object.assign(Error('secret-one executable unavailable'),{code:'ENOENT'}),stderr:''}]){
  assert.throws(()=>verify(result),error=>{assert.match(error.message,/compiler.tar.gz/);assert.match(error.message,result.signal?/signal SIGTERM/:result.error?/launch error ENOENT/:/exit 1/);for(const secret of ['secret-one','secret-two','hidden-token','ghp_123456789','github_pat_123456789'])assert.ok(!error.message.includes(secret));return true;});
 }
 assert.throws(()=>verify({status:2,stderr:'use a .json or .jsonl bundle\n'+'x'.repeat(10000)+'secret-one'}),error=>{assert.match(error.message,/use a .json or .jsonl bundle/);assert.ok(error.message.length<=4096);assert.ok(!error.message.includes('secret-one'));return true;});
 assert.throws(()=>verifyAttestation('compiler.zip','bundle.json',context.candidate,{run:()=>{throw Error('could not launch secret-two');}}),/compiler.zip; launch error: could not launch \[REDACTED\]/);
});
