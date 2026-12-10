import {linuxTarget,retainedProof} from './seed-relink.mjs';
import {releaseContext,releaseIdentity} from './release-source.mjs';import {snapshot} from './release-contracts.mjs';import {recoverKit,validateKit} from './release-kits.mjs';import {qualifyRetained} from './release-retained.mjs';import {refreshContext,refreshBuildPlan} from './seed-refresh.mjs';
import {seedDecision} from './seed-policy.mjs';
import fs from 'node:fs';import path from 'node:path';import {execFileSync} from 'node:child_process';import {pathToFileURL} from 'node:url';
import {root,readJSON,requireThat,newDirectory,options} from './common.mjs';import {TARGETS,fileIdentity,validateReleaseContext} from './release-contracts.mjs';import {githubClient,releaseTransport,verifyAttestation,publishDraft} from './release-github.mjs';
import {qualify} from './release.mjs';
import {retainedInputs,resumeQualification} from './release-reuse.mjs';
import {authenticateRemoteArtifact} from './release-artifact.mjs';
import {writeJSON,validateQualification} from './release-contracts.mjs';
export async function runQualification(directory=root,{out=path.join(directory,'build/release/native')}={}){
 const target=process.env.NATIVE_TARGET;requireThat(TARGETS.includes(target),'Native target required');const arguments_={directory,target,out,publicCommit:process.env.CANDIDATE||null},identity=snapshot(directory,{publicCommit:arguments_.publicCommit}),key=identity.components[target].generation.slice(7);
 if(process.env.GITHUB_OUTPUT)fs.appendFileSync(process.env.GITHUB_OUTPUT,'kit_key='+key+'\n');
 if(process.env.GITHUB_REPOSITORY==='kelftlang/kelft')return qualifyRetained(arguments_);
 const context={repository:process.env.GITHUB_REPOSITORY,workflow:process.env.KELFT_RELEASE_WORKFLOW??'.github/workflows/release.yml',branch:process.env.GITHUB_REF_NAME,token:process.env.GH_TOKEN},local=retainedInputs(path.join(directory,'build/release/reuse'),target);let retained=null;
 if(local){try{const transport=await authenticateRemoteArtifact({directory:local,target,runID:Number(process.env.GITHUB_RUN_ID),...context,expectedCommit:process.env.GITHUB_SHA,kitKey:path.basename(local).startsWith('kit-')?key:null});validateKit(local,directory,target,identity);retained={input:local,transport};}catch(error){console.log('Retained attempt is a cache miss: '+error.message);}}
 if(!retained&&context.token){try{const found=await recoverKit({directory,cache:path.join(directory,'build/release/kits'),target,publicCommit:arguments_.publicCommit,...context});if(found.input)retained=found;}catch(error){console.log('Kit cache miss: '+error.message);}}
 if(!retained)return qualify(arguments_);const report=await resumeQualification({...arguments_,input:retained.input});report.generationReuse.transport=retained.transport;validateQualification(report,report.snapshot);writeJSON(path.join(arguments_.out,'qualification.json'),report);return report;
}
export async function installGH(directory=root){const input=readJSON(path.join(directory,'release-inputs.json')).githubCLI;requireThat(process.platform==='linux'&&process.arch==='x64','Release verification CLI uses native Linux x86-64');const output=newDirectory(path.join(directory,'build/release-gh')),archive=path.join(output,'gh.tar.gz'),response=await fetch(input.url);requireThat(response.ok,'Pinned CLI download failed');const {Readable}=await import('node:stream'),{pipeline}=await import('node:stream/promises');await pipeline(Readable.fromWeb(response.body),fs.createWriteStream(archive,{flags:'wx'}));requireThat(fileIdentity(archive).sha256===input.sha256,'Pinned CLI digest differs');execFileSync('/usr/bin/tar',['-xf',archive,'-C',output]);const binary=path.join(output,'gh_'+input.version+'_linux_amd64/bin');requireThat(execFileSync(path.join(binary,'gh'),['--version'],{encoding:'utf8'}).startsWith('gh version '+input.version+' '),'Pinned CLI version differs');requireThat(process.env.GITHUB_PATH,'Actions PATH file required');fs.appendFileSync(process.env.GITHUB_PATH,binary+'\n');return {version:input.version,archiveSHA256:input.sha256};}
export function checkMacRefreshHost(target,needsBuild,{
  platform=process.platform,arch=process.arch,exec=(tool,args)=>execFileSync(tool,args,{encoding:'utf8'}).trim(),
  access=fs.accessSync,policy=seedDecision
}={}){
  const expected={'macos-arm64':'arm64','macos-x86_64':'x86_64'}[target];
  requireThat(platform==='darwin'&&expected&&arch===(expected==='arm64'?'arm64':'x64')&&exec('/usr/bin/uname',['-m'])===expected,'Expected native macOS runner and Node architecture for '+target);
  if(needsBuild){
    const sdk=args=>exec('/usr/bin/xcrun',['--sdk','macosx',...args]);
    const version=sdk(['--show-sdk-version']);
    requireThat(/^\d+(?:\.\d+)*$/.test(version)&&Number(version.split('.')[0])>=14,'macOS 14.0 deployment requires a compatible SDK: '+version);
    access(sdk(['--show-sdk-path']),fs.constants.R_OK);
    for(const tool of ['clang','ld','codesign_allocate'])access(sdk(['--find',tool]),fs.constants.X_OK);
    access('/usr/bin/codesign',fs.constants.X_OK);
  }
  requireThat(policy('metadata','bootstrap/seeds.json')==='allow','Native macOS seed policy bootstrap failed');
}
export function planRefresh(directory=root,selection='all'){
  requireThat(selection==='all'||TARGETS.includes(selection),'Unknown refresh target');
  const identity=snapshot(directory),{runners}=readJSON(path.join(directory,'release-inputs.json'));
  return (selection==='all'?TARGETS:[selection]).map(target=>{
    const file=path.join(directory,'bootstrap',target,'provenance/refresh.json');
    const prior=fs.existsSync(file)?readJSON(file):null;
    const plan=refreshBuildPlan(target,identity.seeds[target].hosts.boundary,identity.components[target],prior);
    const versionChanged=readJSON(path.join(directory,'bootstrap',target,'release.json')).version!==identity.version;
    const needs_relink=linuxTarget(target)&&(plan.hostBuilt||versionChanged||!retainedProof(directory,target));
    return {target,runner:runners[target],needs_build:plan.hostBuilt,needs_relink};
  });
}
export async function preflight(directory=root){const operation=process.env.RELEASE_OPERATION??'verify',target=process.env.RELEASE_TARGET??'all';requireThat(['verify','prepare','publish','refresh-seeds'].includes(operation),'Unknown release operation');requireThat(target==='all'||TARGETS.includes(target),'Unknown release target');requireThat(['verify','refresh-seeds'].includes(operation)||target==='all','Publication requires all six hosts');const candidate=process.env.RELEASE_CANDIDATE||process.env.GITHUB_SHA;requireThat(/^[a-f0-9]{40}$/.test(candidate??''),'Exact source commit required');const config=readJSON(path.join(directory,'release-inputs.json')),release=readJSON(path.join(directory,'release.json')),version=releaseIdentity(release,fs.readFileSync(path.join(directory,'CHANGELOG.md'),'utf8')).version;
  if(operation==='refresh-seeds'){refreshContext();requireThat(candidate===process.env.GITHUB_SHA,'Seed refresh must use the triggering commit');}
  if(['prepare','publish'].includes(operation)){requireThat(process.env.GITHUB_REPOSITORY==='kelftlang/kelft'&&process.env.GITHUB_REF==='refs/heads/main','Public main workflow required');validateReleaseContext(await releaseContext(githubClient(process.env.GH_TOKEN),candidate,version,{publish:operation==='publish'}),{publish:operation==='publish'});}
  const matrix=operation==='refresh-seeds'?planRefresh(directory,target):(target==='all'?TARGETS:[target]).map(target=>({target,runner:config.runners[target],needs_build:false}));if(process.env.GITHUB_OUTPUT)fs.appendFileSync(process.env.GITHUB_OUTPUT,'candidate='+candidate+'\nmatrix='+JSON.stringify({include:matrix})+'\ntargets='+JSON.stringify(matrix.map(row=>row.target))+'\npublic_commit='+(process.env.GITHUB_REPOSITORY==='kelftlang/kelft'?candidate:'')+'\n');return {operation,candidate,matrix};
}
export async function promote(releaseID,candidate,directory=root){requireThat(process.env.GITHUB_REPOSITORY==='kelftlang/kelft'&&process.env.GITHUB_REF==='refs/heads/main','Public main workflow required');requireThat(/^[a-f0-9]{40}$/.test(candidate??'')&&Number.isSafeInteger(releaseID)&&releaseID>0,'Explicit candidate and draft ID required');const output=newDirectory(path.join(directory,'build/promote-downloads')),transport=releaseTransport(process.env.GH_TOKEN,output),assets=await transport.api('GET','/repos/kelftlang/kelft/releases/'+releaseID+'/assets?per_page=100'),metadata=assets.find(row=>row.name==='release-manifest.json'),signature=assets.find(row=>row.name==='attestations.json');requireThat(metadata&&signature,'Draft metadata or signatures missing');const file=await transport.download(metadata),bundle=await transport.download(signature);verifyAttestation(file,bundle,candidate);const manifest=readJSON(file);requireThat(manifest.snapshot.publicCommit===candidate,'Authenticated manifest identifies a different commit');return publishDraft({context:await releaseContext(transport.api,candidate,manifest.version,{publish:true}),manifest,manifestIdentity:fileIdentity(file),releaseID,...transport});}
if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){const [command,...rest]=process.argv.slice(2);if(command==='check-macos-refresh'){const a=options(rest,['--target','--needs-build']);requireThat(['true','false'].includes(a['needs-build']),'Expected Boolean needs-build');checkMacRefreshHost(a.target,a['needs-build']==='true');}else if(command==='plan-refresh')console.log(JSON.stringify(planRefresh(root,options(rest,['--target']).target),null,2));else if(command==='preflight')console.log(JSON.stringify(await preflight()));else if(command==='qualify')console.log(JSON.stringify(await runQualification()));else if(command==='install-gh')console.log(JSON.stringify(await installGH()));else if(command==='publish'){const args=options(rest,['--release-id','--candidate']);console.log(JSON.stringify(await promote(Number(args['release-id']),args.candidate)));}else throw Error('Expected plan-refresh, preflight, qualify, install-gh or publish');}
